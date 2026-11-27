"""Where the shared activities live, for as long as they live (ADR 0002).

Il server **non e' un archivio**: tiene un'attivita' condivisa finche' serve a
condividerla, e poi la lascia andare. Da qui discendono tre cose che stanno in
questo file e non altrove:

- ogni condivisione nasce con una **scadenza**, non ne acquista una dopo;
- `purge_expired` esiste dal primo giorno, non e' manutenzione da aggiungere;
- non c'e' nessuna tabella di profili, equipaggiamenti o checklist. Quella roba
  resta sul telefono, ed e' il motivo per cui la superficie da sincronizzare e'
  piccola abbastanza da bastare un log.

`sqlite3` della libreria standard e non un ORM. Il carico e' per costruzione
basso — un canale con scadenza, non l'archivio di nessuno — e la parte delicata
qui e' l'assegnazione della sequenza, che va scritta a mano comunque.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path

from . import parameters, plans
from .admin import AdminRole, Credential, Operator, Power, Proposal
from .announcements import content_digest
from .audit import AuditEntry
from .audit import entry_digest as audit_digest
from .crowding import PARTY_MAX, declared_in
from .medals import known_medals
from .operations import (
    DECLINED,
    Operation,
    OperationKind,
    Unauthorised,
    entry_digest,
    require_may_emit,
    require_well_formed,
)
from .tags import tag_key

_log = logging.getLogger(__name__)

#: Quanto resta un link della console scaduto: la finestra del tetto
#: (`admin_auth.ADMIN_LINK_WINDOW`), che un test tiene allineata.
ADMIN_LINK_KEEP = timedelta(minutes=15)

#: Quanto vive una condivisione se nessuno dice altro.
#:
#: Trenta giorni coprono la pianificazione di un'uscita e la finestra meteo che
#: la sposta, senza che il server diventi il diario di nessuno. Si rinnova
#: toccandola: un progetto che si sposta di mese in mese resta condiviso finche'
#: qualcuno lo guarda.
DEFAULT_TTL = timedelta(days=30)

#: Il tetto a quanto puo' vivere una condivisione, in giorni (D104).
#:
#: Lo tiene il server perche' e' li' che i dati stanno: una scadenza scelta dal
#: client e non verificata sarebbe una preferenza, non un limite, e ADR 0002
#: dice che il server e' un canale con scadenza — non l'archivio di nessuno.
MAX_SHARE_DAYS = 30

#: Quanto il **server** si tiene una domanda a un rifugio (D199).
#:
#: Piu' lungo delle 24 ore del dispositivo, e apposta: quello e' il tempo in cui
#: la risposta **si legge**, questo e' il tempo in cui il server la puo' ancora
#: consegnare. Se coincidessero, una risposta scritta a ventitre' ore e mezza
#: sparirebbe dal server prima che il telefono di chi ha chiesto sia tornato in
#: rete a prenderla.
ENQUIRY_TTL = timedelta(days=2)

#: Quanto si aspetta un destinatario che non si collega (D202).
#:
#: Una condivisione se ne va **quando ha raggiunto tutti**, e finche' anche uno
#: solo non ha letto resta li'. Ma "finche'" senza un tetto vuol dire per
#: sempre: chi ha cambiato telefono, chi ha disinstallato, chi non aprira' mai
#: piu' l'app terrebbero aperto un canale che nessuno leggera'.
#:
#: Una settimana perche' e' la scala del rinvio in montagna — un'uscita saltata
#: si rifa' il fine settimana dopo — e perche' e' abbastanza lunga da coprire
#: una vacanza senza campo. Si conta dall'**ultima riga scritta**: un piano
#: corretto ieri e' qualcosa di nuovo da consegnare.
UNDELIVERED_TTL = timedelta(days=7)

#: Per quanto un canale chiuso resta di chi l'ha aperto (D533b, R71).
#:
#: Solo `activity_id` e `author_id`, nient'altro: abbastanza perche' un ex
#: invitato non riapra l'id a nome suo, non abbastanza per essere un archivio.
TOMBSTONE_TTL = timedelta(days=180)

#: L'autore delle lapidi di un account cancellato (R96, D615d). Non e' la forma
#: di nessuno `user_id`, quindi non combacia con chi prova a riaprire.
NOBODY = "-"

#: Gli stati dopo i quali nessuno scrive piu' su quel canale (§4.1, D158).
#:
#: `overdue` **non** c'e', ed e' il punto: da li' si torna a `returned` (D158),
#: e un'uscita in ritardo e' quella che ha piu' bisogno del proprio canale —
#: chiuderlo toglierebbe la strada al rientro che sta per essere dichiarato e
#: spegnerebbe il watchdog (D7) sull'unica uscita che stava sorvegliando.
#: `planned` e `started` nemmeno: la prima aspetta l'avvio, la seconda il
#: rientro.
TERMINAL_STATUS: frozenset[str] = frozenset({"returned", "cancelled"})

#: Quanto resta aperto un canale **dopo** che l'uscita e' finita (D400).
#:
#: Terminale voleva dire « nessuno scrive piu' », e per gli stati e' vero. Ma
#: D373 ha introdotto un'operazione che si scrive **proprio dopo la fine**: il
#: voto. Chiudendo il canale appena il rientro era consegnato, l'`activity_rated`
#: di ogni compagno trovava un 404, restava sul suo telefono, e la media — che
#: ogni dispositivo ricalcola per conto suo (D242) — divergeva su ognuno senza
#: che nessuno sbagliasse in modo visibile.
#:
#: **Un giorno e non una settimana**: il voto si da' guardando le foto la sera
#: stessa o il mattino dopo, non il fine settimana successivo. Il tetto di
#: `UNDELIVERED_TTL` resta sotto e vale comunque.
RATING_WINDOW = timedelta(hours=24)

#: Quanto vive un avviso di affollamento (D201).
#:
#: Tre giorni: l'avviso parla di **una giornata**, e chi lo riceve deve poterlo
#: leggere anche se torna in rete due giorni dopo averlo perso. Piu' lungo
#: sarebbe un archivio di quanta gente c'era, che non serve a nessuno — passata
#: l'uscita, il numero non e' vecchio: e' senza oggetto.
NOTICE_TTL = timedelta(days=3)

#: Quanto resta un piano anonimo dopo il giorno che dichiara (D213).
#:
#: **Si conta dal giorno dell'uscita, non da quando la riga e' arrivata**: un
#: piano mandato tre settimane prima parla lo stesso di quel giorno li', e
#: scadere a partire dall'invio lo toglierebbe dal conteggio proprio mentre si
#: avvicina il momento in cui serve.
#:
#: Un giorno di coda dopo, e non zero: chi guarda la sera stessa deve ancora
#: trovare il numero, e il fuso di chi manda non e' garantito essere il nostro.
#: Piu' lungo sarebbe l'archivio di chi c'era, che ADR 0004 esclude.
PLAN_TTL = timedelta(days=1)

#: Quanto vive un like che **nessuno e' passato a prendere** (D246).
#:
#: Un match consegnato a tutt'e due si cancella da solo, e non aspetta la
#: scadenza. Questa vale per l'altro caso: uno dei due non apre piu' l'app, e
#: senza un tetto quel like resterebbe li' per sempre — mentre il profilo
#: Community deve restare **l'unica cosa senza scadenza** su questo server
#: (R26). Un like e' un canale aperto verso qualcuno, e qui i canali scadono.
#:
#: Trenta giorni come una condivisione (`DEFAULT_TTL`), e per la stessa ragione:
#: coprono l'assenza di chi torna dopo qualche settimana. **Chi non passa entro
#: quel termine perde il match e non lo sapra' mai** — al suo telefono non e'
#: mai esistito. E' il prezzo dichiarato di non tenere un registro permanente.
LIKE_TTL = timedelta(days=30)

#: Quanto un tag lasciato resta di chi l'aveva (D698).
TAG_REST = timedelta(hours=24)

#: Quanto dura la chiusura d'un indirizzo, gradino per gradino (D702): la
#: prima 1 h, poi 5 h, 3 giorni, 1 settimana; oltre, permanente fino allo
#: sblocco dalla console. Un accesso riuscito torna al primo gradino.
LOGIN_LOCK_STEPS = (
    timedelta(hours=1),
    timedelta(hours=5),
    timedelta(days=3),
    timedelta(weeks=1),
)

#: Una scala senza chiusure per tanto si dimentica (D702e).
LOGIN_LOCK_FORGET = timedelta(days=30)

#: Quanto un avviso di carta cambiata aspetta di essere ritirato (D578).
CARD_REFRESH_TTL = timedelta(days=30)

#: Quanto una consegna aspetta la conferma del telefono (D693): dalla prima
#: volta che esce. Dopo, il match vale consegnato e avvisi e richieste di
#: rimatch se ne vanno.
CONFIRM_WINDOW = timedelta(hours=48)

#: Quanti destinatari accetta una richiesta sola (D578): l'Album e' un elenco
#: di persone incontrate, non di migliaia.
CARD_REFRESH_MAX_RECIPIENTS = 200

#: Quanto vive la busta di una sessione web (D28, D270).
#:
#: **Un'ora, ed e' il piu' corto di tutti**: dentro c'e' *tutto* quel che di una
#: persona sta sul telefono — attivita', profilo, equipaggiamento, rubrica — e
#: una busta che resta li' e' l'archivio che ADR 0002 vieta, anche se il server
#: non sa aprirla. **Non serve un logout riuscito perche' sparisca**: basta che
#: l'ora passi, il che copre anche il browser chiuso male.
WEB_SNAPSHOT_TTL = timedelta(hours=1)

# Quanto vive un appaiamento **non ancora compiuto** (D315b).
#
# **Cinque minuti e non un'ora**: e' il tempo di inquadrare un QR, non quello di
# consultare i propri dati. La busta, una volta posata, vive l'ora di D28; e'
# l'attesa fra «il browser ha disegnato il QR» e «il telefono l'ha inquadrato»
# a dover essere corta — una riga che aspetta un telefono che non arrivera' mai
# e' la sola parte di questo giro che un estraneo puo' creare a volonta'.
WEB_PAIRING_TTL = timedelta(minutes=5)

#: Quanti appaiamenti aperti, tutti insieme (D699): l'endpoint e' anonimo. Il
#: limite per IP sta su Cloudflare (D613).
WEB_PAIRINGS_OPEN_MAX = 5000

#: Quanti caratteri vuole la ricerca persone della console (D642). Gemello di
#: `PEOPLE_MIN_QUERY` in `apps/admin/src/components/PeopleRegistry.tsx`.
PEOPLE_MIN_QUERY = 3

_SCHEMA = """
-- L'identita' e' l'unica cosa permanente che il server conserva, ed e' la
-- prima eccezione a V7 dell'intero progetto (D69). Tre campi e basta: chi sei
-- per il server, come si arriva a te, come ti cercano i compagni. Niente nome,
-- niente lingua, niente capacita': quelle stanno sul telefono.
CREATE TABLE IF NOT EXISTS users (
    user_id    TEXT PRIMARY KEY,
    email      TEXT NOT NULL UNIQUE,
    user_tag   TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    -- Quando il tag e' stato scelto, o assegnato dal registro (D563). NULL: e'
    -- ancora quello inventato al primo accesso, e l'app non lo adotta.
    tag_chosen_at TEXT
);

-- I tag appena lasciati (D698): per [TAG_REST] li riprende solo chi li aveva,
-- o inviti e avvisi verso il tag vecchio andrebbero subito a un altro.
CREATE TABLE IF NOT EXISTS resting_tags (
    user_tag    TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL,
    released_at TEXT NOT NULL
);

-- I gettoni non si conservano: si conserva la loro impronta. Un dump di questo
-- database non deve permettere a nessuno di entrare come qualcun altro, e la
-- differenza fra "la tabella e' uscita" e "la tabella e' uscita e sono tutte
-- sessioni valide" e' esattamente questa riga.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(user_id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

-- Il codice d'accesso per email (D686, D687): vive pochi minuti, si consuma,
-- e muore dopo `LOGIN_CODE_ATTEMPTS` errori **per email**. `code_hash` e' un
-- HMAC con la chiave del server, non una chiave primaria: 10^6 codici
-- collidono. `format` e' quello con cui e' nato (`parameters.CODE_FORMATS`):
-- cambiarlo dalla console non rende illeggibili i codici gia' partiti.
CREATE TABLE IF NOT EXISTS magic_links (
    id         INTEGER PRIMARY KEY,
    code_hash  TEXT NOT NULL,
    email      TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    format     INTEGER NOT NULL DEFAULT 2
);

CREATE INDEX IF NOT EXISTS magic_links_by_email ON magic_links (email, created_at);

-- I codici sbagliati, tutti gli indirizzi insieme (D687): solo l'ora. Il tetto
-- per email non ferma chi sparge i tentativi su migliaia di indirizzi (R138).
-- **Nessuna colonna per l'indirizzo o l'IP**: serve a contare, non a sapere chi.
CREATE TABLE IF NOT EXISTS login_code_failures (
    at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS login_code_failures_by_at ON login_code_failures (at);

-- Le chiusure a scalare dell'accesso per email (D702). `email_mac` e'
-- l'impronta HMAC dell'indirizzo, come le sospensioni; `email` in chiaro solo
-- dalla chiusura permanente (`locked_until` NULL), che serve all'elenco della
-- console. `locked_at`: l'ultima chiusura, da cui si contano i 30 giorni.
CREATE TABLE IF NOT EXISTS login_lockouts (
    email_mac    TEXT PRIMARY KEY,
    step         INTEGER NOT NULL,
    locked_at    TEXT NOT NULL,
    locked_until TEXT,
    email        TEXT
);

CREATE TABLE IF NOT EXISTS shared_activities (
    activity_id TEXT PRIMARY KEY,
    author_id   TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    revoked_at  TEXT,
    -- Il watchdog (D7): l'ora di rientro dichiarata nel piano, e l'ultimo
    -- stato che il dispositivo ha detto. Il server non ne inventa nessuno
    -- dei due: li estrae da quel che arriva.
    return_deadline TEXT,
    last_status     TEXT,
    -- L'ultima sequenza **data**, non l'ultima rimasta (R94, D615b): togliere
    -- le operazioni di un account cancellato non deve far ripartire `seq`
    -- sotto il cursore dei compagni, o le righe dopo non arrivano.
    last_seq        INTEGER NOT NULL DEFAULT 0
);

-- Di chi era un canale chiuso dallo sweep (D533b). Nessun contenuto: solo
-- chi puo' riaprire quell'id. Se ne va dopo `TOMBSTONE_TTL` e con `forget_user`.
CREATE TABLE IF NOT EXISTS channel_tombstones (
    activity_id TEXT PRIMARY KEY,
    author_id   TEXT NOT NULL,
    closed_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_members (
    activity_id TEXT NOT NULL REFERENCES shared_activities(activity_id),
    user_id     TEXT NOT NULL,
    invited_at  TEXT,
    joined_at   TEXT,
    left_at     TEXT,
    -- Ha risposto di no (D375). **Non e' un'uscita**: la riga resta, e resta
    -- leggibile — un rifiuto e' una risposta, e cancellarne l'autore
    -- cancellerebbe la risposta (D374). Serve a `pending_invitations` per
    -- smettere di richiedere quel che e' gia' stato deciso: senza, l'invito
    -- rifiutato tornava a ogni sincronizzazione finche' non lo si accettava.
    declined_at TEXT,
    -- Chi e' stato solo notificato (D98): legge il piano e non scrive niente.
    read_only   INTEGER NOT NULL DEFAULT 0,
    -- Fin dove questo destinatario ha letto, e quando (D202).
    --
    -- **E' la ricevuta di consegna**, ed e' l'unica che il server puo'
    -- osservare da se': non e' l'app a dire "l'ho preso", e' il server a
    -- vedere che quel telefono ha chiesto e ha ricevuto. Un ack esplicito
    -- sarebbe piu' preciso — distinguerebbe scaricato da salvato — ma sarebbe
    -- anche una richiesta in piu' a ogni lettura, e un ack perso rimanderebbe
    -- la cancellazione di una settimana.
    --
    -- La **sequenza** e non solo la data: "ha letto" senza dire fin dove non
    -- distingue chi ha visto tutto da chi si e' collegato prima che il piano
    -- arrivasse.
    delivered_seq INTEGER NOT NULL DEFAULT 0,
    delivered_at  TEXT,
    -- Invitato **col tag del rifugio** (spec ruoli): legge la storia ridotta
    -- (D198). Conta l'indirizzo, non il ruolo attivo sul telefono.
    as_refuge   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (activity_id, user_id)
);

CREATE TABLE IF NOT EXISTS operations (
    activity_id TEXT NOT NULL REFERENCES shared_activities(activity_id),
    seq         INTEGER NOT NULL,
    op_id       TEXT NOT NULL,
    actor_id    TEXT NOT NULL,
    kind        TEXT NOT NULL,
    payload     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    prev_hash   TEXT,
    entry_hash  TEXT NOT NULL,
    PRIMARY KEY (activity_id, seq),
    -- L'idempotenza e' un vincolo del database e non una buona intenzione del
    -- client: "niente duplicati" e' nella DoD di F3, e una push ritentata su
    -- una rete che va e viene e' il caso normale, non quello raro.
    UNIQUE (activity_id, op_id)
);

CREATE INDEX IF NOT EXISTS operations_by_activity ON operations (activity_id, seq);

-- Le informazioni che si chiedono a un rifugio (D199).
--
-- **Fuori dal log delle operazioni, ed e' voluto.** Ogni riga di quel log
-- appartiene a un'attivita' condivisa; una domanda a un rifugio non riguarda
-- nessuna uscita — la si fa prima di averne una, ed e' spesso il motivo per cui
-- se ne pianifica una. Attaccarla a un'attivita' avrebbe voluto dire inventarne
-- una finta per poter chiedere se il rifugio e' aperto.
--
-- **Il server non conserva la risposta piu' del necessario**: il timer delle 24
-- ore e' del dispositivo (D199), ma qui dentro le righe scadono comunque con
-- `purge_expired_enquiries` — il canale non e' l'archivio di nessuno
-- (ADR 0002), e una domanda a cui si e' gia' risposto ha finito il suo mestiere.
CREATE TABLE IF NOT EXISTS enquiries (
    enquiry_id  TEXT PRIMARY KEY,
    asker_id    TEXT NOT NULL REFERENCES users(user_id),
    refuge_id   TEXT NOT NULL REFERENCES users(user_id),
    asked_at    TEXT NOT NULL,
    -- La risposta, quando arriva. Nulle finche' il rifugio non ha risposto: e'
    -- la differenza fra "non ha ancora risposto" e "ha risposto che e' chiuso",
    -- che per chi ha chiesto sono due cose molto diverse.
    answered_at TEXT,
    open        INTEGER,
    beds        INTEGER,
    hours       TEXT,
    note        TEXT,
    -- Cosa c'e' oltre ai letti, e di quando sono i dati (D450). Il rifugio li
    -- tiene sul telefono e li manda **rispondendo**: qui stanno per il tempo
    -- che la risposta impiega ad arrivare a chi ha chiesto, e se ne vanno con
    -- lei. Nessuna rotta li legge senza una domanda.
    water       INTEGER,
    winter_room INTEGER,
    -- I posti del locale invernale (D709): un numero suo, non i letti del
    -- rifugio — e' quel che si chiede a un rifugio chiuso.
    winter_beds INTEGER,
    info_updated_at TEXT
);

CREATE INDEX IF NOT EXISTS enquiries_by_refuge ON enquiries (refuge_id, asked_at);
CREATE INDEX IF NOT EXISTS enquiries_by_asker ON enquiries (asker_id, asked_at);

-- L'avviso di affollamento che un rifugio manda a chi e' su quella via (D201).
--
-- **Fuori dal log delle operazioni, come le informazioni** (opzione (a) di
-- R21). Sul log un rifugio non scrive: e' un membro in sola lettura delle
-- uscite che riceve (D197), e il server glielo rifiuta per costruzione. Dargli
-- un'operazione da emettere avrebbe incrinato proprio la frase su cui D197
-- poggia; qui invece "il rifugio non scrive sul log di nessuno" resta vero
-- senza eccezioni.
--
-- Il conteggio e' **un numero e basta**: chi lo riceve non deve poter risalire
-- a chi ci sara'. E' anche perche' puo' andare a tutti senza dire niente di
-- nessuno.
CREATE TABLE IF NOT EXISTS crowding_notices (
    notice_id    TEXT PRIMARY KEY,
    refuge_id    TEXT NOT NULL REFERENCES users(user_id),
    recipient_id TEXT NOT NULL REFERENCES users(user_id),
    sent_at      TEXT NOT NULL,
    -- Di quale via, giorno e ora si parla: chi riceve deve poter capire a
    -- quale delle proprie uscite si riferisce senza indovinare.
    route        TEXT NOT NULL,
    wall         TEXT NOT NULL,
    day          TEXT NOT NULL,
    -- Le due cifre **separate** fino in fondo (D201). Sommarle qui vorrebbe
    -- dire perdere la distinzione proprio nel punto in cui viaggia.
    on_target    INTEGER NOT NULL,
    on_fallback  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS notices_by_recipient ON crowding_notices (recipient_id, sent_at);

-- I piani anonimi che formano il conteggio dell'affollamento (D213, ADR 0004).
--
-- **Non c'e' nessuna colonna che dica di chi sia questa riga**, e non e' una
-- dimenticanza: e' la decisione. Un `author_id` qui — anche solo per
-- "sapere chi cancellare" — trasformerebbe la tabella nel registro di chi va
-- dove, che e' l'archivio che ADR 0002 vieta. Il server conta senza sapere
-- chi, e non puo' trattenere quel che non riceve.
--
-- `row_id` e' scelto **dal dispositivo** ed e' opaco: serve a correggere e a
-- ritirare la propria riga senza doverla firmare. Chi la manda se lo tiene;
-- il server non sa a quale telefono appartenga.
--
-- `route`, `wall`, `day`: la chiave del conteggio (D201), gia' normalizzate
-- da chi le manda. `attack_from`/`attack_to` sono la finestra dichiarata, su
-- cui si guarda la vicinanza a ±30' — la tolleranza sta nel dominio, non qui.
--
-- `is_fallback`: se per **questa** cordata il posto e' un ripiego. Le due
-- cifre restano separate fino a chi legge (D201): sommarle direbbe che chi ci
-- andra' solo col brutto tempo ci va di sicuro.
--
-- `user_tag` c'e' **solo** se chi manda ha acceso «Pubblica nella Community»
-- (D213), ed e' l'unica colonna che possa legare la riga a qualcuno. NULL e'
-- il caso normale, e resta NULL anche quando il pacchetto e' diretto a un
-- rifugio: quel nominativo prosegue verso il rifugio senza fermarsi qui.
CREATE TABLE IF NOT EXISTS crowding_plans (
    row_id      TEXT PRIMARY KEY,
    route       TEXT NOT NULL,
    wall        TEXT NOT NULL,
    day         TEXT NOT NULL,
    attack_from TEXT,
    attack_to   TEXT,
    is_fallback INTEGER NOT NULL DEFAULT 0,
    user_tag    TEXT,
    -- Quante persone e' la cordata (D280). **Una cifra, non i nomi**: il piano
    -- porta i tag di chi e' stato invitato, e qui ne resta solo quanti erano.
    -- Default 1 perche' una cordata e' almeno chi l'ha scritta.
    people      INTEGER NOT NULL DEFAULT 1,
    -- Quando la riga e' arrivata: serve a spazzare, non a riconoscere.
    sent_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS plans_by_key ON crowding_plans (route, wall, day);

-- L'indice della **parete intera** (D280): `plans_by_key` parte da `route`, e
-- una domanda che non nomina la via non lo puo' usare — sarebbe una scansione
-- della tabella a ogni giorno guardato.
CREATE INDEX IF NOT EXISTS plans_by_wall ON crowding_plans (wall, day);

-- Il profilo Community: chi si e' reso cercabile, e cosa mostra (D222, ADR 0005).
--
-- **E' l'eccezione piu' larga a ADR 0002 di tutto il prodotto**, ed e' scritta
-- qui perche' sia leggibile dove vive: ogni altra cosa su questo server ha una
-- scadenza — un'ora (D24), il rientro (D202), il giorno dichiarato (D213) —
-- mentre questa riga **resta finche' uno resta iscritto**. Quel che la rende
-- accettabile non e' una promessa ma `forget_community_member` piu' in giu':
-- uscendo non deve restare niente, e un test lo verifica (R26).
--
-- **Elenco chiuso**, come il filtro verso i rifugi (D198): un campo nuovo del
-- profilo non compare qui da solo. Quel che di proposito **non c'e'**:
-- l'inventario (salgono `equipment_level`, i livelli e non l'elenco di
-- quel che possiedi — da `equipaggiato` non si torna indietro, come S5), il
-- logbook, le uscite, le persone da contattare, la posizione. **Nemmeno i
-- voti**: sale `rating`, che e' la media gia' fatta (D242), non le stellate
-- che la compongono ne' chi le ha date.
--
-- `contact_channel` e `contact_value` stanno qui perche' devono — dopo un
-- match qualcuno deve poterli mostrare — ma **non escono da nessuna ricerca**:
-- il solo modo di leggerli e' `contact_for_match`, che il match lo verifica a
-- ogni richiesta (ADR 0005 §3, chiude R16).
--
-- **Le foto non ci sono, e non e' una dimenticanza** (§5): sono contenuto
-- generato dagli utenti e portano moderazione e rimozione (R14). Entrano
-- insieme alla procedura di segnalazione, non prima.
CREATE TABLE IF NOT EXISTS community_profiles (
    user_id         TEXT PRIMARY KEY REFERENCES users(user_id),
    -- Il cancello (D39, D48-D50): sono i filtri di D47.
    gender          TEXT NOT NULL,
    birth_year      INTEGER NOT NULL,
    city            TEXT NOT NULL,
    -- La carta (D44, D223): bio e profilo di arrampicata.
    bio             TEXT,
    wall_profiles   TEXT,
    hold_types      TEXT,
    rock_types      TEXT,
    -- A tre stati (D223): "non l'ho detto" e "ho detto di no" sono risposte
    -- diverse a un filtro, quindi NULL non e' 0.
    trad_capable    INTEGER,
    -- Calcolati dal device (D51, D679), mai l'inventario che li produce.
    -- **Il nome della colonna e' rimasto**: dal D679 contiene la mappa
    -- `{disciplina: livello}` in JSON; una riga scritta prima ha una sola
    -- parola e si legge come nessun livello.
    equipment_level TEXT NOT NULL,
    -- La media delle uscite (D242), calcolata dal device come `equipment_level`
    -- e per la stessa ragione: **non c'e' nessuna tabella di voti** qui, e
    -- nessun registro di chi era in cordata con chi (D237). Sale il numero gia'
    -- fatto, e da un numero non si torna alle uscite che l'hanno prodotto.
    --
    -- NULL **non e' zero stelle**: e' "sotto soglia, non abbastanza uscite per
    -- dire" (D242), e chi legge la carta non deve vedere niente. Scrivere 0
    -- renderebbe «nessuno l'ha valutato» indistinguibile da «valutato pessimo».
    --
    -- ⚠️ Non verificabile dal server (R28): eccezione accettata sapendolo, ed e'
    -- quel che il disclaimer del cancello avverte (D241).
    rating          REAL,
    rating_count    INTEGER NOT NULL DEFAULT 0,
    -- Sale, non esce (D42): vedi `contact_for_match`.
    contact_channel TEXT NOT NULL,
    contact_value   TEXT NOT NULL,
    joined_at       TEXT NOT NULL,
    -- La pubblica P-256 del telefono (D633), 65 byte `raw` in base64url: con
    -- lei chi mette like cifra le chiavi delle proprie riservate per questa
    -- persona. NULL per chi ha un'app di prima: a lui non si cifra niente.
    public_key      TEXT,
    -- Lo stile grafico della carta (D643g): l'id di un pacchetto `styles`
    -- pubblicato. NULL = Standard, anche per uno stile poi ritirato.
    style           TEXT,
    -- Le medaglie dichiarate (D688), JSON di id sull'elenco chiuso di
    -- `medals.py`. NULL = un'app di prima, nessuna.
    medals          TEXT
);

-- Le capacita' dichiarate, una riga per disciplina (D58, ADR 0005 §1).
--
-- **Sono le undici caselle del Profilo**, non un riassunto: la carta di un
-- altro mostra le righe che mostra la propria, o sarebbero due tabelle diverse
-- per la stessa domanda. Il server **non le interpreta** — non sa cosa sia un
-- grado ne' quale casella valga per quale disciplina (su skialp `trad_grade` e'
-- la difficolta' sciistica, D93): le tiene e le ridà, e la lettura sta sul
-- device che conosce gli elenchi dal seed.
--
-- **Righe e non colonne del profilo**: quattro discipline per undici caselle
-- sarebbero quarantaquattro colonne, e una disciplina nuova le allargherebbe.
--
-- **Una disciplina muta non ha una riga**: il device manda solo quelle che
-- dichiarano qualcosa (`_declaresSomething`), perche' «non ha dichiarato» e
-- «ha dichiarato niente» sono due risposte diverse — la stessa distinzione per
-- cui `rating` sale NULL sotto soglia (D242).
--
-- Cancellate da `forget_community_member` insieme al profilo (R26).
CREATE TABLE IF NOT EXISTS community_skills (
    user_id               TEXT NOT NULL REFERENCES users(user_id),
    sport                 TEXT NOT NULL,
    comfort_grade         TEXT,
    limit_grade           TEXT,
    -- Il grado trad, **o la difficolta' sciistica su skialp** (D93): e' la
    -- stessa casella, e due colonne per un dato solo direbbero due cose.
    trad_grade            TEXT,
    km_comfort            INTEGER,
    ascent_comfort_metres INTEGER,
    min_per_pitch_leader  INTEGER,
    min_per_pitch_second  INTEGER,
    min_per_abseil        INTEGER,
    confidence            TEXT,
    start_year            INTEGER,
    PRIMARY KEY (user_id, sport)
);

-- Le foto della Community (ADR 0007). **Due regimi in una tabella sola.**
--
-- La distinzione e' `position`: **la prima e' pubblica e in chiaro**, le altre
-- sono **blob cifrati** che il server non sa leggere. Non e' un'incoerenza —
-- sono due situazioni diverse e ognuna prende il meccanismo che le e' proprio:
--
-- * sfogliando il destinatario e' **chiunque sia in Community**, e cifrare per
--   un pubblico indistinto e' una serratura con la chiave attaccata (la chiave
--   dovrebbe stare in ogni telefono); in cambio, in chiaro, **il server puo'
--   guardare cosa trasporta**, che e' quel che rende possibile la scansione e
--   la rimozione di R14;
-- * dopo il match i destinatari sono **due e noti**, quindi vale il modello
--   della busta web (D270): device cifra, chiave con la consegna (D246), qui
--   resta un blob opaco.
--
-- ⚠️ **Il punto delicato e' il confine, non il cifrario**: il guasto da rendere
-- impossibile e' che una foto riservata esca dalla parte pubblica. Per questo
-- `community_photo_public` **nomina `position = 1`** invece di filtrare dopo, e
-- la lettura pubblica non puo' nemmeno vedere le altre — la stessa mossa con
-- cui `_to_community_card` lascia vuoto il contatto (D42).
--
-- **Il regime si decide caricando, non leggendo**: una foto che potesse
-- cambiare lato sarebbe una foto privata che un giorno diventa pubblica per un
-- difetto.
--
-- Cancellate da `forget_community_member` insieme al profilo (R26).
CREATE TABLE IF NOT EXISTS community_photos (
    user_id    TEXT NOT NULL REFERENCES users(user_id),
    -- 1 = la pubblica. Le altre in ordine di carosello, come sul device (D43).
    position   INTEGER NOT NULL,
    -- I byte: **in chiaro se `position = 1`**, altrimenti cifrati.
    blob       BLOB NOT NULL,
    -- Nonce e MAC solo per le cifrate: NULL sulla pubblica, che non ne ha.
    nonce      BLOB,
    mac        BLOB,
    -- **Quale chiave chiude la riservata, non la chiave** (D633): SHA-256 della
    -- chiave, in base64url. La chiave non sale piu' — sale solo cifrata per
    -- ciascun destinatario, in `community_photo_keys`. NULL sulla pubblica.
    key_id     TEXT,
    PRIMARY KEY (user_id, position)
);

-- La chiave di una riservata, **cifrata per un destinatario** (D633, ADR 0007).
--
-- Il telefono di chi possiede la foto la cifra con ECDH fra la propria privata
-- e la pubblica del destinatario: il server tiene byte che **non sa aprire**.
-- Una riga vale solo se `key_id`, `owner_pub` e `reader_pub` sono ancora quelli
-- di oggi: una foto cambiata o un telefono nuovo la rendono muta, e la consegna
-- non la porta.
--
-- **E' un canale, non un archivio**: si consuma alla consegna (match o carta
-- cambiata), scade con i like (`LIKE_TTL`) e se ne va con unlike, blocco e
-- uscita dalla Community, nei due versi.
CREATE TABLE IF NOT EXISTS community_photo_keys (
    owner_id   TEXT NOT NULL REFERENCES users(user_id),
    reader_id  TEXT NOT NULL REFERENCES users(user_id),
    position   INTEGER NOT NULL,
    key_id     TEXT NOT NULL,
    wrapped    BLOB NOT NULL,
    nonce      BLOB NOT NULL,
    mac        BLOB NOT NULL,
    owner_pub  TEXT NOT NULL,
    reader_pub TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (owner_id, reader_id, position)
);

-- Chi ha bloccato chi (D46). Il blocco si applica **sul server**: filtrarlo sul
-- device sarebbe nascondere un pulsante (S1), e chi e' bloccato non deve
-- comparire con nessuna combinazione di filtri.
CREATE TABLE IF NOT EXISTS community_blocks (
    blocker_id TEXT NOT NULL REFERENCES users(user_id),
    blocked_id TEXT NOT NULL REFERENCES users(user_id),
    blocked_at TEXT NOT NULL,
    PRIMARY KEY (blocker_id, blocked_id)
);

-- Chi ha messo like a chi (D40). **Il match non e' una tabella**: e' la
-- condizione «esistono tutt'e due i like», e si legge da qui. Tenerne una terza
-- vorrebbe dire due verita' sullo stesso fatto, e prima o poi divergono — un
-- like cancellato e un match rimasto in piedi aprirebbe un contatto che nessuno
-- dei due ha piu' concesso.
--
-- **Un like non si legge, se non e' ricambiato.** Chi lo riceve non lo sa e non
-- ha un endpoint per saperlo: sapere «qualcuno ti ha messo like» e' la
-- meccanica che R13 vieta di esibire, e l'unica cosa osservabile e' il match.
--
-- Niente colonna per il conteggio giornaliero di D41: **il tetto lo conta il
-- device**. Il server non lo verifica, quindi non e' una regola ma una
-- convenzione dell'interfaccia (R27).
CREATE TABLE IF NOT EXISTS community_likes (
    liker_id TEXT NOT NULL REFERENCES users(user_id),
    liked_id TEXT NOT NULL REFERENCES users(user_id),
    liked_at TEXT NOT NULL,
    -- Quando **questo** che ha messo like ha ricevuto il tag dell'altro (D246).
    --
    -- E' la ricevuta di consegna dei match, ed e' la stessa mossa di
    -- `delivered_at` su `activity_members` (D202): non e' l'app a dire «l'ho
    -- preso», e' il server a vedere che quel telefono ha chiesto e ha ricevuto.
    --
    -- **Quando tutt'e due sono segnati, i due like si cancellano**: da li' in
    -- poi la relazione vive solo negli Album sui due telefoni, e il server non
    -- tiene nessun registro di chi si e' accoppiato con chi. E' la ragione per
    -- cui il contatto viaggia **insieme** al tag e non a parte: dopo la
    -- cancellazione non ci sarebbe piu' modo di chiederlo.
    delivered_at TEXT,
    -- La prima volta che il match e' uscito verso **questo** (D693): da li'
    -- aspetta la conferma del telefono al massimo `CONFIRM_WINDOW`.
    offered_at TEXT,
    PRIMARY KEY (liker_id, liked_id)
);

-- Il tetto dei like (D41, D752): **quando**, mai **chi**. Una riga per like
-- nuovo, senza l'altro: un registro di chi ha messo like a chi e' quel che D693
-- cancella. Si butta dopo un giorno e uscendo dalla Community (R26).
CREATE TABLE IF NOT EXISTS community_like_log (
    user_id  TEXT NOT NULL REFERENCES users(user_id),
    liked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS community_like_log_by_user
    ON community_like_log (user_id, liked_at);

-- L'avviso «la mia carta e' cambiata» (D578).
--
-- **Non porta la carta**: dice solo «il mittente ha qualcosa da rimandare al
-- destinatario». La carta si compone al ritiro dal profilo di oggi, la stessa
-- che esce dallo sfoglio — nessuna seconda copia che invecchi qui.
--
-- **E' un legame fra due persone che il server vede**, ed e' l'eccezione a
-- D246 che D578 accetta: esiste **solo in transito** (una riga per coppia, si
-- cancella al ritiro, scade a `CARD_REFRESH_TTL`) e sparisce con chi esce dalla
-- Community. Il match, da solo, resta dimenticato.
CREATE TABLE IF NOT EXISTS community_card_refreshes (
    sender_id TEXT NOT NULL REFERENCES users(user_id),
    recipient_id TEXT NOT NULL REFERENCES users(user_id),
    created_at TEXT NOT NULL,
    -- La prima consegna (D693): la riga resta fino alla conferma, al massimo
    -- `CONFIRM_WINDOW` da qui.
    offered_at TEXT,
    PRIMARY KEY (sender_id, recipient_id)
);

-- «Mi interessi di nuovo» (D583).
--
-- Dopo un match consegnato i due like non esistono piu' (D246): chi elimina il
-- contatto e rimette «Mi interessa» ha un like solo sul server, e l'altro non
-- ricambia perche' ha gia' quella persona nell'Album. Questa riga e' il
-- segnale che lo dice all'altro: **solo il tag, mai la carta**.
--
-- **E' un legame fra due persone che il server vede**, eccezione a D246 della
-- stessa natura di D578: una riga per coppia, si cancella al ritiro, scade con
-- `CARD_REFRESH_TTL`, sparisce con chi esce dalla Community. Non verifica nulla:
-- decide chi la riceve, e solo se quella persona e' ancora nel suo Album.
CREATE TABLE IF NOT EXISTS community_rematch_requests (
    sender_id TEXT NOT NULL REFERENCES users(user_id),
    recipient_id TEXT NOT NULL REFERENCES users(user_id),
    created_at TEXT NOT NULL,
    -- La prima consegna (D693), come per le carte cambiate.
    offered_at TEXT,
    PRIMARY KEY (sender_id, recipient_id)
);

-- La busta della sessione web (D270, ADR 0002).
--
-- **Il server non sa cosa contenga**, e non e' una figura retorica: `blob` e'
-- cifrato con una chiave che sta sul device e passa al browser per un altro
-- canale. Qui non c'e' nessuna colonna leggibile oltre a chi e' e quando
-- scade, e **non va aggiunta**: se il server potesse filtrare o cercare
-- dentro lo snapshot, per un'ora sarebbe l'archivio che ADR 0002 vieta.
--
-- **Una sola busta per utente.** Aprire una sessione nuova sostituisce quella
-- di prima invece di affiancarla: due buste vive vorrebbero dire che chiudere
-- una sessione ne lascia un'altra leggibile, e nessuno saprebbe quale.
--
-- `expires_at` e' l'unica cosa che il server capisce di questa riga, e la
-- scopa la usa per buttarla: `purge_expired_snapshots` (D28).
CREATE TABLE IF NOT EXISTS web_snapshots (
    user_id    TEXT PRIMARY KEY REFERENCES users(user_id),
    blob       BLOB NOT NULL,
    nonce      BLOB NOT NULL,
    mac        BLOB NOT NULL,
    -- **L'appaiamento che ritira questa busta** (D315): il browser non sa di
    -- chi sia e non deve saperlo. Sta qui e non in una tabella sua perche'
    -- appaiamento compiuto e busta sono la stessa cosa vista da due lati —
    -- nascono insieme e muoiono insieme, e due righe da tenere allineate
    -- sarebbero due occasioni perche' un ritiro sopravviva alla busta.
    --
    -- Torna NULL al primo ritiro riuscito: si consegna **una volta sola**.
    pairing_id TEXT,
    -- **La pubblica del telefono**, perche' il browser possa derivare la stessa
    -- chiave (D315a). E' meta' di uno scambio ECDH: da sola non apre niente, e
    -- il server che la conserva non guadagna nessuna capacita' di leggere.
    device_pub TEXT,
    -- Il sigillo della pubblica col segreto del QR (D533a): il browser lo
    -- verifica prima di derivare. Il server lo porta e non lo sa rifare.
    device_mac TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    -- **Il testimone** (ADR 0006, D743). L'impronta del gettone che il browser
    -- ha ricevuto al ritiro: il gettone vive solo nel tab, qui c'e' lo SHA-256.
    browser_token TEXT,
    -- Chi scrive: NULL o 'device' (il telefono), 'asked' (il browser ha
    -- chiesto), 'browser', 'refused', 'returned' (il browser ha restituito e le
    -- modifiche aspettano il telefono), 'lost' (il telefono le ha riprese senza
    -- poterle applicare), 'unsure' (riprese da un'app che non dice se le ha
    -- lette). Gli ultimi due il telefono li legge 'device' (D812).
    baton      TEXT,
    baton_at   TEXT,
    -- **Le modifiche del browser, cifrate come la busta**: il server le porta
    -- al telefono e non le apre (D416). Si buttano quando il telefono riprende.
    edits_blob  BLOB,
    edits_nonce BLOB,
    edits_mac   BLOB
);

-- L'appaiamento in attesa: il browser ha chiesto, il telefono non ha ancora
-- inquadrato (D315).
--
-- **Sta in una tabella sua e non in `web_snapshots`**, perche' nasce **prima
-- che si sappia di chi sia**: chi apre il browser non e' autenticato, e la riga
-- esiste per qualche minuto senza nessun `user_id` a cui appenderla. Metterla
-- fra le buste vorrebbe dire o una FK che non si puo' soddisfare, o righe senza
-- utente in una tabella che ne tiene una per utente.
--
-- **`pairing_id` sta in chiaro e non e' un segreto**: e' nel QR, quindi si deve
-- assumere noto a chiunque veda lo schermo (D315b). Non autorizza niente da
-- solo — chi lo copia ritira byte che non sa aprire.
CREATE TABLE IF NOT EXISTS web_pairings (
    pairing_id  TEXT PRIMARY KEY,
    -- La pubblica del browser, che il telefono ritira e usa per derivare.
    browser_pub TEXT NOT NULL,
    -- Il sigillo della pubblica col segreto del QR (D533a): lo verifica il
    -- telefono. Il segreto sta solo sullo schermo, mai qui.
    browser_mac TEXT,
    -- La pubblica del telefono che ha inquadrato, annunciata **prima** della
    -- busta (D676): con le due pubbliche browser e telefono mostrano lo stesso
    -- numero, e chi inquadra lo sceglie. Una sola, e di un solo account.
    device_pub     TEXT,
    device_mac     TEXT,
    device_user_id TEXT,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);

-- Chi e' sospeso dalla Community, e perche' (D397, attua D56).
--
-- **Tabella sua, non una colonna di `community_profiles`**, e la ragione e'
-- R26: uscendo dalla Community non deve restare niente, e
-- `forget_community_member` cancella quella riga. Una sospensione appesa li'
-- **se ne andrebbe uscendo** — cioe' chi e' sospeso si toglierebbe la
-- sospensione uscendo e rientrando, che e' esattamente il gesto che deve
-- restare inutile.
--
-- Punta a `users` e non a `community_profiles` per la stessa ragione: il
-- profilo puo' non esserci, la persona si'.
--
-- **Non ha una scadenza** (D397a): dura finche' un Moderator la toglie. Una
-- data che scade da sola direbbe che il caso e' chiuso senza che nessuno lo
-- abbia guardato.
-- **La sospensione sopravvive alla cancellazione dell'account** (D397, D636):
-- di chi se ne va da sospeso resta solo l'HMAC dell'email, con la chiave nel
-- file accanto al database (`SUSPENSION_KEY_SUFFIX`), mai l'email. Chi rientra
-- con quell'email riprende la sospensione e la riga se ne va: da li' la toglie
-- un Moderator come ogni altra.
CREATE TABLE IF NOT EXISTS suspended_emails (
    email_mac    TEXT PRIMARY KEY,
    reason       TEXT NOT NULL,
    suspended_by TEXT NOT NULL,
    suspended_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS community_suspensions (
    user_id      TEXT PRIMARY KEY REFERENCES users(user_id),
    -- Il motivo (S7). **Non esce mai verso il sospeso**: la schermata dice di
    -- contattare l'amministratore, e un motivo scritto per l'audit non e' un
    -- testo pensato per chi lo legge di se'.
    reason       TEXT NOT NULL,
    suspended_by TEXT NOT NULL,
    suspended_at TEXT NOT NULL
);

-- Le segnalazioni (D408, chiude il terzo passo di R14).
--
-- **Bloccare non e' segnalare** (D260): il blocco nasconde a chi blocca e non
-- dice niente a nessuno; questa e' la strada per cui una foto o una bio arriva
-- a un Moderator. Senza, `reports_handle` (D407) sarebbe un gesto che nessuno
-- puo' chiedere.
--
-- **Chi segnala si sa**, e non e' un dettaglio di implementazione: serve al
-- Moderator per pesare la segnalazione — dieci persone diverse su una stessa
-- carta non sono la stessa cosa di una persona sola — e serve a far valere il
-- tetto settimanale. E' un dato sensibile e **non lascia il server**: nessuna
-- rotta dell'app lo restituisce.
--
-- **Il motivo e' un elenco chiuso, non testo libero**: un campo libero sarebbe
-- un canale di messaggi verso un Moderator, e andrebbe moderato a sua volta.
CREATE TABLE IF NOT EXISTS community_reports (
    -- Chi segnala. **Sta nella chiave**: la stessa persona non segnala due
    -- volte lo stesso contenuto della stessa carta — riaprirebbe la stessa
    -- voce in coda, e basterebbe premere due volte per pesare il doppio.
    reporter_id  TEXT NOT NULL REFERENCES users(user_id),
    subject_id   TEXT NOT NULL REFERENCES users(user_id),
    -- Cosa si segnala: `photo` o `bio`, **gli stessi di `community_takedowns`**
    -- (D407), perche' sono i due contenuti che un Moderator sa togliere.
    -- Segnalare quel che non si puo' rimuovere sarebbe una coda senza uscita.
    what         TEXT NOT NULL CHECK (what IN ('photo', 'bio')),
    -- Il perche', da un elenco chiuso.
    reason       TEXT NOT NULL CHECK (
        reason IN ('inappropriate', 'not_a_person', 'impersonation', 'spam', 'other')
    ),
    reported_at  TEXT NOT NULL,
    PRIMARY KEY (reporter_id, subject_id, what)
);

-- Cosa un Moderator ha tolto dalla carta di qualcuno (D407, attua R14 e D56).
--
-- **Temporanea e revocabile**, come una sospensione: `reports_handle` nasconde
-- e rimuove, e cio' che si rimette a posto non e' una punizione ma una
-- correzione. Una rimozione definitiva vorrebbe una decisione diversa, non un
-- `DELETE` in piu'.
--
-- **Una riga per contenuto, non per persona**: togliere la foto e togliere la
-- bio sono due gesti distinti — una faccia inadatta non rende inadatte le
-- parole, e viceversa — e una colonna `bio_rimossa`/`foto_rimossa` sulla stessa
-- riga renderebbe impossibile revocarne una sola senza rileggere l'altra.
--
-- **Sta in una tabella sua e non su `community_profiles`**, per la ragione di
-- D397c: uscire dalla Community cancella quel profilo (R26), e una rimozione
-- appesa li' **se ne andrebbe uscendo** — uscire e rientrare sarebbe il modo di
-- rimettersi in vetrina una foto che un Moderator aveva tolto.
--
-- **E' il server a dover ricordare, non il device.** Qui la fonte di verita' e'
-- rovesciata rispetto ad ADR 0002: il telefono non sa di essere stato moderato
-- e continua a mandare la sua foto a ogni sincronizzazione. Se la rimozione
-- fosse un `DELETE` sulla riga della foto, **la prima sincronizzazione la
-- rimetterebbe** — e nessuno se ne accorgerebbe, perche' il gesto in console
-- avrebbe risposto 204.
CREATE TABLE IF NOT EXISTS community_takedowns (
    user_id    TEXT NOT NULL REFERENCES users(user_id),
    -- Cosa e' stato tolto: `photo` o `bio`. **Elenco chiuso** — un valore
    -- sconosciuto sarebbe un contenuto senza regola di rimozione.
    what       TEXT NOT NULL CHECK (what IN ('photo', 'bio')),
    -- Il motivo (S7). **Non esce mai verso chi l'ha subita**, come in D397f:
    -- e' scritto per l'audit e per il Moderator che rileggera'.
    reason     TEXT NOT NULL,
    removed_by TEXT NOT NULL,
    removed_at TEXT NOT NULL,
    PRIMARY KEY (user_id, what)
);

-- Le annotazioni di una via (D891): **anonime e senza scadenza**, eccezione ad
-- ADR 0002 come l'affollamento. Nessuna colonna per l'autore: sarebbe il
-- registro di chi va dove (D213). Al piu' `NOTES_PER_ROUTE` per via, la
-- nuova scaccia la piu' vecchia. La via e' nome + parete in minuscolo, come
-- in `crowding_plans`.
CREATE TABLE IF NOT EXISTS route_notes (
    note_id    TEXT PRIMARY KEY,
    route      TEXT NOT NULL,
    wall       TEXT NOT NULL,
    -- Il giorno dell'uscita, non dell'invio: e' quello che si legge.
    day        TEXT NOT NULL,
    body       TEXT NOT NULL,
    -- Il giorno dell'invio, **mai l'ora** (D896); l'ordine fra le note di
    -- uno stesso giorno lo tiene `rowid`.
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS route_notes_by_route ON route_notes (route, wall, created_at);

-- Quanti invii ha fatto un account in un giorno (D891, D896), **senza dire
-- dove ne' a che ora**: serve solo al tetto. **Nessuna ora, qui ne' in
-- `route_notes`**: con l'istante in tutte e due una JOIN rifaceva l'autore
-- di ogni nota (Codex c16-M1). Si pota a ogni invio.
CREATE TABLE IF NOT EXISTS route_note_counts (
    user_id TEXT NOT NULL REFERENCES users(user_id),
    day     TEXT NOT NULL,
    sent    INTEGER NOT NULL,
    PRIMARY KEY (user_id, day)
-- **Senza rowid** (Codex c17-M1): l'upsert teneva il rowid della prima nota
-- del giorno dell'account, e una JOIN per posizione con `route_notes` rifaceva
-- l'autore. Ordinata per chiave, la tabella non dice in che ordine si e' scritto.
) WITHOUT ROWID;

-- Chi ha segnalato un'annotazione (D891): una volta a testa. **Non esce verso
-- l'app**; il Moderator vede quante.
CREATE TABLE IF NOT EXISTS route_note_reports (
    note_id     TEXT NOT NULL REFERENCES route_notes(note_id),
    reporter_id TEXT NOT NULL REFERENCES users(user_id),
    reported_at TEXT NOT NULL,
    PRIMARY KEY (note_id, reporter_id)
);

-- Il listino dei pacchetti (D404, attua D272) e il registro delle discipline
-- (D404, attua D341). **Stessa storia di `refuge_registry`**: stavano
-- nell'ambiente perche' la console non esisteva, e l'ambiente resta **il seme
-- del primo avvio** — a tabella piena non si legge piu', o quel che l'Admin
-- ritira tornerebbe al riavvio.
--
-- **Tre tabelle e non una**: sono tre listini che si pubblicano separatamente,
-- e un'unica tabella "configurazione" con una colonna `tipo` renderebbe una
-- riga storta di un listino capace di rompere gli altri due.
CREATE TABLE IF NOT EXISTS catalog_packages (
    -- Zona, tipo e dettaglio: la stessa chiave di `Package.key`, e per la
    -- stessa ragione — a parita' di chiave l'ultima pubblicazione vince.
    zone         TEXT NOT NULL,
    kind         TEXT NOT NULL,
    detail       TEXT,
    version      TEXT NOT NULL,
    url          TEXT NOT NULL,
    -- **Senza impronta non si annuncia** (D272c): il device non potrebbe
    -- verificare niente, e l'unica difesa diventerebbe facoltativa.
    sha256       TEXT NOT NULL,
    bytes        INTEGER,
    published_by TEXT,
    published_at TEXT NOT NULL,
    -- `detail` e' `NULL` per le voci che non ne hanno, e in SQLite due `NULL`
    -- non sono uguali: la chiave primaria non li terrebbe distinti. Si
    -- normalizza a stringa vuota **scrivendo**, e si rilegge a `None`.
    PRIMARY KEY (zone, kind, detail)
);

-- Vie c2c viste dal giro e non ancora nei pacchetti (D918). Nessun dato
-- personale: `decided_by` e' un operatore, non un utente.
CREATE TABLE IF NOT EXISTS c2c_candidates (
    c2c_id      TEXT PRIMARY KEY,
    zone        TEXT NOT NULL,
    discipline  TEXT NOT NULL,
    title       TEXT NOT NULL,
    route_type  TEXT,
    state       TEXT NOT NULL CHECK (state IN ('new', 'discarded', 'imported', 'linked')),
    reason      TEXT,
    found_at    TEXT NOT NULL,
    decided_at  TEXT,
    decided_by  TEXT,
    commit_sha  TEXT,
    match_kind      TEXT,
    match_route_id  TEXT,
    match_label     TEXT
);
CREATE TABLE IF NOT EXISTS c2c_scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    outcome      TEXT
);

CREATE TABLE IF NOT EXISTS registered_disciplines (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    colour       TEXT NOT NULL,
    icon         TEXT NOT NULL,
    -- **Si spegne, non si cancella** (D383): una disciplina ritirata resta
    -- nell'indice spenta, o i device che ce l'hanno non saprebbero mai che e'
    -- stata ritirata — l'indice e' l'elenco intero, non un'aggiunta.
    enabled      INTEGER NOT NULL DEFAULT 1,
    position     INTEGER NOT NULL DEFAULT 0,
    registered_by TEXT,
    registered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discipline_fields (
    id               TEXT PRIMARY KEY,
    -- Nomi separati da `;`, come sul filo: **il server non sa cosa siano**
    -- (D300), trasporta nomi e il device decide quali esistano. Spacchettarli
    -- in righe darebbe una struttura a un dato che qui non ha significato.
    route_fields     TEXT NOT NULL DEFAULT '',
    activity_fields  TEXT NOT NULL DEFAULT '',
    skill_fields     TEXT NOT NULL DEFAULT '',
    -- La stima come JSON, o `NULL`. **`NULL` non e' «nessun campo»**: e'
    -- «non dichiara una stima», che sul filo diventa `{"kind": "none"}` (D335).
    estimate         TEXT,
    registered_at    TEXT NOT NULL
);

-- Quali `@rifTag` sono di un rifugio, e di quale casella (D403, attua D196).
--
-- **Fin qui stava nell'ambiente** (`FOUR_MONKEYS_REFUGES`), che era il ripiego
-- dichiarato da D196 finche' non esisteva una console. Ora la fonte e' questa
-- tabella, e l'ambiente e' **solo un seme**: si legge al primo avvio, quando la
-- tabella e' vuota, e da li' in poi mai piu' — o una revoca fatta dalla console
-- tornerebbe indietro al riavvio, che e' peggio che non avere la revoca.
--
-- **Non e' un ruolo con dei poteri** (D196): dice che quel tag e' di quel
-- rifugio, non che il rifugio possa fare qualcosa agli altri.
CREATE TABLE IF NOT EXISTS refuge_registry (
    -- Senza chiocciola e minuscolo, come lo confronta `registry()`.
    tag         TEXT PRIMARY KEY,
    email       TEXT NOT NULL,
    -- Chi l'ha verificato e quando. **Non punta a `operators`**: un operatore
    -- revocato resta il nome di chi ha verificato, e una FK verso una riga che
    -- puo' sparire toglierebbe proprio quel nome (stessa ragione di D401a).
    verified_by TEXT,
    verified_at TEXT NOT NULL,
    -- Anche Utente (spec ruoli 2026-11-17): **un registrato e' puro** finche'
    -- l'Admin non lo accende.
    user_role   INTEGER NOT NULL DEFAULT 0,
    -- La gestione di prima, quando la casella nuova non ha ancora un account
    -- (D901, Codex c17-M3): al suo primo accesso le passano cordate e domande
    -- in attesa. NULL dopo il passaggio.
    handover_from TEXT
);

-- Chi e' un'azienda, e quale (D454a). **Gemella di `refuge_registry`**, e per
-- la stessa ragione: il tipo di account non si chiede a chi entra, glielo si
-- dice guardando qui (D210, S1).
--
-- **La verifica non e' una formalita'**: quel che un'azienda pubblica arriva a
-- ogni telefono (D454b), quindi una riga qui dentro vale piu' di una riga nel
-- registro dei rifugi — un rifugio si mostra a chi lo cerca, un'azienda parla
-- a tutti.
CREATE TABLE IF NOT EXISTS company_registry (
    -- Senza chiocciola e minuscolo, come lo confronta `company_registry()`.
    tag         TEXT PRIMARY KEY,
    email       TEXT NOT NULL,
    -- Il nome esteso, che nelle vetrine sta sotto agli oggetti pubblicati.
    name        TEXT NOT NULL,
    -- Chi l'ha verificata e quando. **Non punta a `operators`**, come in
    -- `refuge_registry`: un operatore revocato resta il nome di chi ha
    -- verificato, e una FK verso una riga che puo' sparire lo toglierebbe.
    verified_by TEXT,
    verified_at TEXT NOT NULL,
    -- Le vetrine in cui puo' pubblicare dall'app, separate da `;` (D832e).
    -- **Vuoto = nessuna**: il ripiego e' chiuso, le apre l'Admin da console.
    kinds       TEXT NOT NULL DEFAULT '',
    -- Anche Utente (spec ruoli 2026-11-17): **un registrato e' puro** finche'
    -- l'Admin non lo accende.
    user_role   INTEGER NOT NULL DEFAULT 0
);

-- Chi puo' usare la console (D55, D56, D363). **Tabella separata da `users`**,
-- e non una colonna la' dentro: un privilegio appeso all'anagrafica di chi va
-- in montagna finirebbe per essere letto dagli stessi endpoint che servono
-- l'app. Cosi' invece nessuna richiesta dell'app ha un ruolo da guardare.
--
-- **Nessuna riga si crea da qui a runtime senza esserlo gia'** (S3): il primo
-- operatore si insedia fuori, come il database.
CREATE TABLE IF NOT EXISTS operators (
    operator_id TEXT PRIMARY KEY,
    -- L'email con cui si entra in console. Non e' quella di `users`, e non e'
    -- vincolata a esserlo: chi modera puo' non essere iscritto al prodotto.
    email       TEXT NOT NULL UNIQUE,
    role        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    -- Revocato **quando**, non cancellato (D401): `audit_log` nomina
    -- `operator_id`, e una riga sparita toglierebbe dal registro il nome di chi
    -- ha agito — cioe' proprio cio' che S4 conserva.
    revoked_at  TEXT
);

-- Le sessioni di console. Stessa regola dei gettoni dell'app — si conserva
-- **l'impronta**, mai il gettone — e una scadenza molto piu' corta (S7).
--
-- Tabella sua e non `sessions`: un gettone della console e uno dell'app non
-- devono poter essere scambiati l'uno per l'altro da una query scritta male.
CREATE TABLE IF NOT EXISTS operator_sessions (
    token_hash  TEXT PRIMARY KEY,
    operator_id TEXT NOT NULL REFERENCES operators(operator_id),
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);

-- Il registro di cio' che Admin e Moderator fanno (S4).
--
-- **Append-only**: nessun metodo di `Store` aggiorna o cancella una riga di
-- questa tabella, e non e' una dimenticanza da colmare. `seq` e' densa e ogni
-- riga sigilla la precedente, cosi' che togliere o cambiare qualcosa a meta'
-- si veda (`audit.verify_chain`).
--
-- **`subject_id` non e' una foreign key**, ed e' voluto: la riga deve
-- sopravvivere alla cancellazione di chi nomina, o il log perderebbe proprio le
-- azioni piu' gravi — e l'unico modo per far sparire un abuso dal registro
-- sarebbe cancellare la vittima.
--
-- **Nessuna colonna porta un dato dell'utente**: si annota su chi si e' agito,
-- mai cosa c'era scritto. Un audit che copia il contenuto ne diventa una
-- seconda copia, permanente, dove nessuna scadenza arriva.
CREATE TABLE IF NOT EXISTS audit_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    operator_id TEXT NOT NULL,
    role        TEXT NOT NULL,
    power       TEXT NOT NULL,
    subject_id  TEXT,
    reason      TEXT,
    -- 0 quando la guardia ha rifiutato: **il tentativo si registra**, ed e' il
    -- primo segno che un account e' in mano a qualcun altro.
    allowed     INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    prev_hash   TEXT,
    entry_hash  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_log_by_operator ON audit_log (operator_id, seq);

-- Il primo fattore per entrare in console (D409). Stessa forma di
-- `magic_links` e **tabella sua**: un link dell'app non deve poter aprire la
-- console per una query scritta male, e i due hanno tetti e durate diverse.
--
-- **Non conserva `operator_id`** ma l'email, come l'altro: fra la richiesta e
-- l'uso un ruolo puo' essere stato revocato, e il link deve valere per chi e'
-- adesso — non per chi era quando l'ha chiesto.
CREATE TABLE IF NOT EXISTS admin_links (
    token_hash TEXT PRIMARY KEY,
    email      TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS admin_links_by_email ON admin_links (email, created_at);

-- Le passkey della console (D366). **Non e' un segreto**: la chiave pubblica
-- non apre niente, e chi la legge non puo' firmare. Il segreto sta
-- nell'authenticator di chi la possiede e non esce mai da li' — e' la ragione
-- per cui un dump di questo database non da' a nessuno un secondo fattore.
--
-- `credential_id` e' **PRIMARY KEY e non una colonna qualunque**: la stessa
-- credenziale registrata due volte darebbe due contatori, e il piu' basso
-- accetterebbe per sempre una firma che l'altro rifiuta come clonata.
CREATE TABLE IF NOT EXISTS passkeys (
    credential_id TEXT PRIMARY KEY,
    operator_id   TEXT NOT NULL REFERENCES operators(operator_id),
    public_key    TEXT NOT NULL,
    -- L'ultimo contatore visto. Cresce a ogni firma **se** l'authenticator lo
    -- usa; 0 fisso vuol dire che non lo tiene, e allora non sorveglia niente —
    -- ed e' per questo che le due colonne sotto esistono (D367).
    sign_count    INTEGER NOT NULL,

    -- **Se la credenziale vive su un dispositivo solo** (`single_device`) o si
    -- sincronizza fra piu' (`multi_device`). Una sincronizzata non tiene il
    -- contatore **per costruzione**: e' copiata apposta, e contare le firme di
    -- una copia non direbbe niente. La console pretende `single_device`
    -- (D367): quel che sorveglia la clonazione non e' il contatore, e' che la
    -- chiave **non sia fatta per essere copiata**.
    device_type   TEXT NOT NULL DEFAULT 'single_device',

    created_at    TEXT NOT NULL,
    last_used_at  TEXT
);

CREATE INDEX IF NOT EXISTS passkeys_by_operator ON passkeys (operator_id);

-- Le sfide in attesa di risposta (D366).
--
-- **Una sola per operatore e scopo**: la chiave primaria e' la coppia, non la
-- sfida. Chi chiede due volte ne ha una sola valida, e non si accumulano righe
-- che restano firmabili — ognuna in piu' e' una finestra aperta.
--
-- `purpose` separa registrare da entrare: una sfida emessa per aggiungere una
-- chiave **non deve poter essere spesa per aprire una sessione**.
CREATE TABLE IF NOT EXISTS passkey_challenges (
    operator_id TEXT NOT NULL REFERENCES operators(operator_id),
    purpose     TEXT NOT NULL,
    challenge   TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    PRIMARY KEY (operator_id, purpose)
);

-- Le prove di step-up emesse da `/step-up` (D369, D532a).
--
-- **La prova e' una riga, non un testo che il client compone**: chi ha solo
-- il gettone non puo' fabbricarla. Si conserva l'impronta, come i gettoni di
-- sessione; `used_at` la spende una volta sola (D369b).
CREATE TABLE IF NOT EXISTS step_up_proofs (
    token_hash    TEXT PRIMARY KEY,
    operator_id   TEXT NOT NULL REFERENCES operators(operator_id),
    credential_id TEXT NOT NULL,
    verified_at   TEXT NOT NULL,
    used_at       TEXT
);

-- Le proposte in attesa del secondo paio d'occhi (D368, S6).
--
-- **Nessuna colonna dice "eseguita"**: `used_at` dice che l'autorizzazione e'
-- stata **ritirata**, che e' un fatto di questa tabella. Cosa sia successo poi
-- lo racconta `audit_log`, e tenerlo in due posti darebbe due verita'.
--
-- `subject_id` **non e' una foreign key**, come in `audit_log` e per la stessa
-- ragione: la riga deve sopravvivere a cio' che nomina — una proposta di
-- cancellazione, una volta spesa, parla di un account che non c'e' piu'.
CREATE TABLE IF NOT EXISTS proposals (
    proposal_id TEXT PRIMARY KEY,
    power       TEXT NOT NULL,
    subject_id  TEXT NOT NULL,
    reason      TEXT NOT NULL,
    -- Il gesto approvato (R93, D615a): `role:<ruolo>`, `revoke`, o NULL.
    action      TEXT,
    proposed_by TEXT NOT NULL REFERENCES operators(operator_id),
    proposed_at TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    -- Chi ha approvato. **Diverso da `proposed_by`**, e non e' il database a
    -- garantirlo ma `four_eyes.approve`: un CHECK non saprebbe registrare il
    -- tentativo, e un rifiuto che non lascia traccia e' proprio quello che
    -- interessa vedere.
    approved_by TEXT REFERENCES operators(operator_id),
    approved_at TEXT,
    used_at     TEXT
);

CREATE INDEX IF NOT EXISTS proposals_by_proposer ON proposals (proposed_by, proposed_at);

-- Le vetrine (D440, attua D412). **Un archivio, non un canale**: qui non c'e'
-- nessuna scadenza, perche' cio' che deve raggiungere anche chi si iscrivera'
-- domani non puo' scadere. Stesso modello di rifugi, listino e discipline.
--
-- **Nessuna colonna nomina chi guarda**, e non e' una dimenticanza: non ci sono
-- viste, contatori per utente ne' `user_id` da nessuna parte (D412). Un server
-- che sapesse cosa uno salva saprebbe cosa gli interessa — e i segnalibri
-- restano sul device.

-- Il piano dell'account (D745b): l'ultimo verdetto di una ricevuta verificata.
-- Una riga per account; senza riga e' Base. **Niente della ricevuta**: ne' il
-- testo ne' l'id della transazione, solo quel che serve a decidere.
CREATE TABLE IF NOT EXISTS account_plans (
    user_id     TEXT PRIMARY KEY REFERENCES users(user_id),
    plan        TEXT NOT NULL,
    expires_at  TEXT,
    verified_at TEXT NOT NULL,
    store       TEXT NOT NULL
);

-- Di chi e' un acquisto dello store (D898, Codex c16-M4): la stessa ricevuta
-- da un altro account non lo fa Pro. **Solo l'impronta** (sha256 di store e
-- transazione), non l'id: basta a riconoscerla, non a rileggerla.
CREATE TABLE IF NOT EXISTS receipt_claims (
    claim   TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id)
);

-- Le pastiglie in cima a una vetrina (D412b): discipline, fonti, produttori.
CREATE TABLE IF NOT EXISTS showcase_categories (
    id       TEXT PRIMARY KEY,
    -- Quale vetrina: gli stessi cinque nomi di `CommunityMore` sul device.
    kind     TEXT NOT NULL,
    label    TEXT NOT NULL,
    -- Il nome del disegno nel set scaricato (D305), non un file. `NULL` non e'
    -- un ripiego: senza disegno resta il nome, che e' il default (D412b).
    logo     TEXT,
    -- **Si spegne, non si cancella** (D383, D404): l'indice e' l'elenco intero,
    -- e una riga sparita non direbbe ai device che e' stata ritirata.
    enabled  INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0,
    published_by TEXT,
    published_at TEXT NOT NULL,
    -- L'azienda che l'ha creata dall'app (D832f); `NULL` = dell'Admin.
    company_tag TEXT,
    -- 1 se a spegnerla e' stato l'Admin (D832c): l'azienda non la riaccende.
    admin_off INTEGER NOT NULL DEFAULT 0
);

-- Le vetrine spente dalla console (D586). **Una vetrina senza riga e' accesa**:
-- il ripiego e' « tutto visibile », e un elenco di spente e' tutto cio' che il
-- device deve sapere. Si spegne e si riaccende, **non si cancella** (D383).
CREATE TABLE IF NOT EXISTS screen_switches (
    kind       TEXT PRIMARY KEY,
    enabled    INTEGER NOT NULL,
    reason     TEXT,
    changed_by TEXT,
    changed_at TEXT NOT NULL
);

-- I parametri di piattaforma scritti dalla console (D614, `parameters.py`).
-- **Una chiave senza riga vale il seme dell'ambiente**: la riga c'e' solo da
-- quando un Admin l'ha scritta. Elenco chiuso di chiavi, deciso nel codice.
CREATE TABLE IF NOT EXISTS platform_parameters (
    key        TEXT PRIMARY KEY,
    value      INTEGER NOT NULL,
    reason     TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    changed_at TEXT NOT NULL
);

-- Gli avvisi della piattaforma (D725). **Nessuna colonna per utente**: il
-- server non sa chi ha letto cosa. `seq` nasce alla pubblicazione e cresce al
-- ritiro: e' il cursore del telefono. Una bozza non ha `seq` e non esce.
-- Ritirato = lapide: corpo e immagine via, la riga resta perche' un telefono
-- spento da mesi deve ancora poter togliere l'avviso.
CREATE TABLE IF NOT EXISTS announcements (
    id             TEXT PRIMARY KEY,
    seq            INTEGER UNIQUE,
    state          TEXT NOT NULL,
    body_md        TEXT,
    image          BLOB,
    image_sha256   TEXT,
    content_sha256 TEXT,
    created_by     TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    published_at   TEXT,
    withdrawn_at   TEXT
);

-- Quel che una vetrina espone. **Una vetrina non racconta: rimanda** (D412c),
-- quindi qui sta il minimo per riconoscere l'oggetto piu' il link.
CREATE TABLE IF NOT EXISTS showcase_items (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    -- **FK verso la categoria**: una voce senza la pastiglia che la filtra non
    -- sarebbe raggiungibile in nessuna vetrina.
    category_id TEXT NOT NULL REFERENCES showcase_categories(id),
    title       TEXT NOT NULL,
    -- Dove porta il tocco. **Validato scrivendo** (D440b): solo http/https, o
    -- un `javascript:` pubblicato da console arriverebbe a ogni telefono.
    link        TEXT NOT NULL,
    subtitle    TEXT,
    description TEXT,
    image       TEXT,
    -- L'impronta dei byte dell'immagine (D455a). **Sta accanto al nome e non
    -- al posto suo**: il nome dice quale file, l'impronta se e' cambiato — e
    -- senza, il device dovrebbe scaricarlo per scoprirlo.
    image_sha256 TEXT,
    -- **Il tag dell'azienda che l'ha pubblicata** (D461e). Non e'
    -- `published_by`, che e' l'operatore di console (D440) e risponde a « chi
    -- ha premuto », non a « di chi e' ». `NULL` per quel che ha pubblicato
    -- l'Admin, ed e' il ripiego giusto: quelle voci non sono di nessuna
    -- azienda, e nessuna deve poterle ritirare.
    company_tag TEXT,
    author      TEXT,
    year        INTEGER,
    published_on TEXT,
    -- **In centesimi** (D440d): un `double` in una vetrina che monetizza e' un
    -- errore di arrotondamento che qualcuno paga.
    price       INTEGER,
    seats       INTEGER,
    taken_seats INTEGER,
    starts_at   TEXT,
    ends_at     TEXT,
    -- I luoghi separati da `;`, come i campi delle discipline (D300): il server
    -- trasporta nomi e non sa cosa siano.
    places      TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    position    INTEGER NOT NULL DEFAULT 0,
    published_by TEXT,
    published_at TEXT NOT NULL,
    -- 1 se a spegnerla e' stato l'Admin (D832c): l'azienda non la riaccende.
    admin_off   INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS showcase_items_by_kind ON showcase_items (kind, category_id);

-- Condivisione temporanea di piani e Target tramite link/codice breve.
-- Canale con scadenza (ADR 0002, V7): scade in `purge_expired_shared_items`
-- e se ne va subito con `forget_user`.
CREATE TABLE IF NOT EXISTS shared_items (
    code         TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    author_id    TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS shared_items_by_expiry ON shared_items (expires_at);
CREATE INDEX IF NOT EXISTS shared_items_by_author ON shared_items (author_id);
"""
# La busta si ritira **per appaiamento**, non per utente: l'indice sta sulla
# colonna con cui si cerca. Non in _SCHEMA perche' su un database piu' vecchio
# di D315 la colonna non esiste ancora, e uno `executescript` che la citasse
# fallirebbe prima che `_add_missing_columns` possa aggiungerla.
_WEB_SNAPSHOTS_INDEX = (
    "CREATE INDEX IF NOT EXISTS web_snapshots_by_pairing ON web_snapshots (pairing_id)"
)


#: Accanto al database: gli id degli account cancellati (D624).
FORGOTTEN_SUFFIX = ".cancellati"

#: Il file della chiave con cui si conserva l'impronta dell'email di un
#: sospeso che si cancella (D636). **Fuori dal database**: un dump senza questo
#: file non dice di chi sono le impronte. Va nel backup insieme al DB.
SUSPENSION_KEY_SUFFIX = ".chiave-sospesi"

#: Quanto una scrittura aspetta un lock prima di "database is locked" (D623).
BUSY_TIMEOUT_SECONDS = 15.0

#: Quanto vive una condivisione temporanea di piano o Target (ADR 0002).
SHARED_ITEM_TTL = timedelta(days=7)

#: Quante condivisioni temporanee attive puo' tenere un account (V7).
SHARED_ITEMS_MAX_ACTIVE = 30

#: Tetto in byte al JSON di una condivisione temporanea.
SHARED_ITEM_MAX_BYTES = 512 * 1024

#: Forma del codice di condivisione (`secrets.token_urlsafe(16)`).
SHARED_ITEM_CODE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


class LikeSlot(Enum):
    """L'esito di `take_like_slot`."""

    TAKEN = "taken"
    QUOTA = "quota"
    PLAN = "plan"


class NotShared(Exception):
    """L'attivita' non e' condivisa, o non lo e' piu'."""


class NotTheAuthor(Exception):
    """L'id e' di un canale chiuso di qualcun altro: non lo si riapre (D533b)."""


class ShareQuotaReached(Exception):
    """Oggi questo autore ha gia' aperto `SHARES_PER_DAY` canali (D640)."""


class RouteNoteQuotaReached(Exception):
    """Oggi costui ha gia' mandato `NOTES_PER_DAY` annotazioni (D891)."""


class ReportQuotaReached(Exception):
    """Questa settimana costui ha gia' mandato il tetto di segnalazioni (D408)."""


class PairingsFull(Exception):
    """Gli appaiamenti aperti sono gia' [WEB_PAIRINGS_OPEN_MAX] (D699)."""


class BadActivityId(ValueError):
    """Un id d'attivita' fuori dalla forma di [ACTIVITY_ID] (R88)."""


#: La forma di un id d'attivita' (R88, D613). Un UUID v4 del device ci sta;
#: **`:` no**, perche' separa l'id dal resto in `crowding_plans.row_id`, e un id
#: `<altrui>:target` toccherebbe le righe di un altro. Fuori anche `%` e `_`.
ACTIVITY_ID = re.compile(r"[A-Za-z0-9-]{1,64}")


class Revoked(Exception):
    """L'autore ha chiuso il canale: non si scrive piu'."""


class OpIdTaken(Exception):
    """L'`op_id` e' gia' di un'operazione d'altro attore o d'altro tipo.

    La ritentata vale solo per **la stessa** operazione: restituire quella di
    un altro sarebbe rispondere «fatto» a un gesto mai scritto.
    """


class LastAdmin(Exception):
    """Il gesto lascerebbe la console senza Admin (D401), deciso dentro la
    transazione che scrive: due revoche incrociate non passano entrambe."""


def _locked_in(db: sqlite3.Connection, mac: str, now: datetime) -> bool:
    row = db.execute(
        "SELECT locked_until FROM login_lockouts WHERE email_mac = ?", (mac,)
    ).fetchone()
    if row is None:
        return False
    return row["locked_until"] is None or datetime.fromisoformat(row["locked_until"]) > now


def _lock_in(db: sqlite3.Connection, mac: str, email: str, now: datetime) -> None:
    """Un gradino in piu' sulla scala di [email] (D702)."""
    row = db.execute(
        "SELECT step, locked_at FROM login_lockouts WHERE email_mac = ?", (mac,)
    ).fetchone()
    forgotten = row is None or datetime.fromisoformat(row["locked_at"]) <= now - LOGIN_LOCK_FORGET
    step = 1 if forgotten else row["step"] + 1
    # **Per sempre, e in chiaro, solo per chi ha un account** (Codex c11 L3-4,
    # D711): un indirizzo senza account resta all'ultimo gradino a tempo, con
    # la sola impronta, e si dimentica come gli altri. Altrimenti chiunque
    # faceva tenere al server, senza scadenza, email di terzi (ADR 0002, R26).
    has_account = db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone() is not None
    if not has_account:
        step = min(step, len(LOGIN_LOCK_STEPS))
    permanent = step > len(LOGIN_LOCK_STEPS)
    until = None if permanent else (now + LOGIN_LOCK_STEPS[step - 1]).isoformat()
    db.execute(
        "INSERT OR REPLACE INTO login_lockouts (email_mac, step, locked_at, locked_until, email) "
        "VALUES (?, ?, ?, ?, ?)",
        (mac, step, now.isoformat(), until, email if permanent else None),
    )


class Redeemed(Enum):
    """Com'e' andato un codice d'accesso (D687)."""

    ok = "ok"
    wrong = "wrong"
    #: Troppi errori, tutti gli indirizzi insieme: non si e' nemmeno provato.
    throttled = "throttled"


class ReceiptClaimed(Exception):
    """L'acquisto dello store e' gia' legato a un altro account (D898)."""


class TagTaken(Exception):
    """Lo `@userTag` chiesto e' gia' di qualcun altro (D145).

    **Dire che e' preso e' voluto**, ed e' l'unico punto in cui il server lo
    ammette: altrove risponde uguale che un tag esista o no (D80), perche' li'
    la domanda la fa chi cerca un altro. Qui la fa chi vuole essere trovato, e
    un "no" senza motivo lo lascerebbe a indovinare per sempre.
    """

    def __init__(self, user_tag: str) -> None:
        super().__init__(f"{user_tag} e' gia' preso")
        self.user_tag = user_tag


@dataclass(frozen=True, slots=True)
class User:
    """Chi sei per il server, e niente di piu'.

    Tre campi: l'identificatore, l'email con cui si entra, lo `@userTag` con cui
    ti invitano. Nome, lingua, capacita', equipaggiamento e attivita' restano
    sul telefono — e' tutto il senso di ADR 0002.
    """

    user_id: str
    email: str
    user_tag: str
    created_at: datetime

    #: Il tag e' stato scelto, o assegnato dal registro (D563). Falso: e' quello
    #: inventato al primo accesso.
    tag_confirmed: bool = False


@dataclass(frozen=True, slots=True)
class WrappedPhotoKey:
    """La chiave di una riservata cifrata per un destinatario (D633).

    `wrapped`, `nonce` e `mac` sono AES-GCM della chiave a 32 byte, con una
    chiave che il server non ha: ECDH fra la privata di chi possiede e la
    pubblica di chi legge.
    """

    position: int
    key_id: str
    wrapped: bytes
    nonce: bytes
    mac: bytes


@dataclass(frozen=True, slots=True)
class CommunityPhoto:
    """Una foto della Community (ADR 0007).

    **`position == 1` e' la pubblica**, in chiaro: `nonce` e `mac` sono `None`
    perche' non c'e' niente da sigillare. Le altre sono blob cifrati che il
    server **non sa leggere**, e li ridà com'e' a chi ha la chiave.

    Il server non guarda dentro nessuna delle due: quel che distingue i due
    regimi e' **da quale lettura escono**, non un campo da controllare.
    """

    position: int
    blob: bytes
    nonce: bytes | None = None
    mac: bytes | None = None

    #: Quale chiave chiude la riservata (D633): SHA-256 in base64url, **non la
    #: chiave**. La chiave viaggia solo cifrata per chi la riceve.
    key_id: str | None = None

    @property
    def is_public(self) -> bool:
        """La prima, e solo la prima."""
        return self.position == PUBLIC_PHOTO_POSITION


#: La posizione della foto pubblica (ADR 0007). **Una sola, ed e' la prima**:
#: e' il confine fra i due regimi, e sta qui invece che sparso nelle query.
PUBLIC_PHOTO_POSITION = 1


@dataclass(frozen=True, slots=True)
class CommunitySkill:
    """Le capacita' dichiarate per una disciplina (D58, ADR 0005 §1).

    **Il server non le interpreta**: non sa cosa sia un grado, ne' quale casella
    valga per quale disciplina — su skialp `trad_grade` e' la difficolta'
    sciistica (D93). Le tiene e le ridà; la lettura sta sul device, che conosce
    gli elenchi dal seed.

    **Nullo non e' zero**: chi non ha dichiarato il grado limite non ha
    dichiarato niente, e uno zero direbbe una cosa precisa e falsa.
    """

    sport: str
    comfort_grade: str | None = None
    limit_grade: str | None = None
    trad_grade: str | None = None
    km_comfort: int | None = None
    ascent_comfort_metres: int | None = None
    min_per_pitch_leader: int | None = None
    min_per_pitch_second: int | None = None
    min_per_abseil: int | None = None
    confidence: str | None = None
    start_year: int | None = None


@dataclass(frozen=True, slots=True)
class CommunityProfile:
    """Un profilo cercabile (D222, ADR 0005 §1).

    **Elenco chiuso**: quel che non e' nominato qui non sale. In particolare non
    salgono inventario, logbook, uscite, persone da contattare e posizione — e
    `equipment_levels` sono il **risultato** del calcolo di D679, non
    l'inventario che li produce: da `equipaggiato` il server non torna a quali rinvii uno
    abbia, come S5.

    Le tre liste della tassonomia (D58) viaggiano **come testo** e non come
    righe a se': sono elenchi chiusi che il device conosce dal seed, e
    normalizzarle qui vorrebbe dire una seconda copia della tassonomia da
    tenere allineata (R24 e' gia' un esempio di come finisce).

    `contact_channel`/`contact_value` sono **vuoti su una carta**: chi le legge
    da `community_cards` non li riceve, e l'unico modo di averli e'
    `contact_for_match` (§3, R16). Niente foto (§5, R14).
    """

    user_id: str
    gender: str
    birth_year: int
    city: str
    bio: str | None
    wall_profiles: str | None
    hold_types: str | None
    rock_types: str | None
    trad_capable: bool | None
    #: `{id disciplina: livello}` (D679).
    equipment_levels: dict[str, str]

    #: La media delle uscite (D242), calcolata dal device. `None` sotto soglia,
    #: e **non e' zero stelle**: chi legge non deve vedere niente.
    rating: float | None
    #: Su quante uscite e' fatta `rating`. Zero quando non si mostra.
    rating_count: int

    contact_channel: str
    contact_value: str
    joined_at: datetime

    #: Le capacita' dichiarate (D58), una voce per disciplina che dice qualcosa.
    #: Vuota **non e' "non ne ha"**: e' un profilo che non le porta.
    skills: tuple[CommunitySkill, ...] = ()

    #: La pubblica P-256 del telefono (D633): con lei si cifrano le chiavi
    #: delle riservate per questa persona. `None` per un'app di prima.
    public_key: str | None = None

    #: Lo stile della carta (D643g), gia' sull'elenco chiuso. `None` = Standard.
    style: str | None = None

    #: Le medaglie dichiarate (D688), gia' sull'elenco chiuso. **Non
    #: verificabili** (R140): il telefono le calcola dal proprio Archivio.
    medals: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SharedActivity:
    activity_id: str
    author_id: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None

    def is_live(self, now: datetime) -> bool:
        return self.revoked_at is None and self.expires_at > now


@dataclass(frozen=True, slots=True)
class Invitation:
    """Un invito in sospeso, come lo vede chi l'ha ricevuto.

    Il tag dell'autore e non il suo identificatore, perche' e' quel che si legge
    a schermo: "chiodo ti ha invitato" e' un invito, "utente 3f2a... ti ha
    invitato" e' un messaggio di sistema.

    **Il piano viaggia con l'invito** (D216). Prima l'invito portava solo un
    identificatore, e il piano scendeva dal log **dopo** l'accettazione: due
    passaggi dal server per una cosa sola, e in mezzo un invitato che doveva
    dire di si' a una via di cui non sapeva ne' il nome ne' l'ora.
    """

    activity_id: str
    author_id: str
    author_tag: str
    invited_at: datetime

    #: Il piano com'era all'ultima riga che l'ha toccato, o None se il canale
    #: non ne ha ancora vista nessuna. **None e' un invito valido**: un piano
    #: che non c'e' non e' un motivo per non far vedere che qualcuno ti ha
    #: invitato, ed e' quel che si vede se l'autore condivide e invita prima
    #: che la sua stessa `activity_shared` sia partita.
    plan: dict[str, object] | None = None


@dataclass(frozen=True, slots=True)
class Enquiry:
    """Una domanda a un rifugio, con la sua risposta se e' arrivata (D199).

    I **tag** e non solo gli identificatori, perche' e' quel che si legge a
    schermo dalle due parti: il rifugio deve sapere **a chi** risponde — una
    richiesta anonima e' una richiesta a cui non si puo' rispondere — e chi ha
    chiesto deve vedere di quale rifugio e' la risposta che sta leggendo.
    """

    enquiry_id: str
    asker_id: str
    asker_tag: str
    refuge_id: str
    refuge_tag: str
    asked_at: datetime

    answered_at: datetime | None
    open: bool | None
    beds: int | None
    hours: str | None
    note: str | None
    water: bool | None
    winter_room: bool | None
    winter_beds: int | None

    #: Di quando sono i dati che il rifugio ha mandato (D450d). Diverso da
    #: `answered_at`: quello dice quando ha premuto invia, questo quando ha
    #: guardato i letti l'ultima volta — ed e' la differenza fra una risposta
    #: di stasera e una compilata a maggio e spedita oggi da sola.
    info_updated_at: datetime | None

    @property
    def answered(self) -> bool:
        return self.answered_at is not None


@dataclass(frozen=True, slots=True)
class CrowdingNotice:
    """Quanta gente c'e' su una via, come lo dice un rifugio (D201).

    Le **due cifre separate** fino a chi legge: sommarle direbbe che dieci
    cordate ci vanno quando nove ci andranno solo se il tempo gira storto.
    """

    notice_id: str
    refuge_tag: str
    sent_at: datetime
    route: str
    wall: str
    day: datetime
    on_target: int
    on_fallback: int


#: Gli stati in cui un'uscita **non e' piu' gente in parete** (D285).
#:
#: Annullata: non ci va nessuno. Conclusa: ci sono gia' andati, e il conteggio
#: guarda avanti — chi chiede «quanti ci saranno» non vuole chi c'e' stato.
#:
#: **Avviata no**, ed e' il punto: quelli sono esattamente i presenti.
_STATUS_WITHOUT_CROWDING = frozenset({"cancelled", "returned"})


def day_key(day: datetime) -> str:
    """La chiave del giorno nel conteggio: **il giorno civile, senza fuso**.

    Il guasto che questa funzione esiste per chiudere: la chiave era
    `day.isoformat()`, cioe' una stringa **con l'offset dentro**, e il
    confronto in SQL e' testuale. Le righe si scrivevano dal piano condiviso —
    che viaggia in UTC — e si leggevano dal `DateTime` del telefono, che ha il
    suo fuso: `2026-08-19T00:00:00+00:00` e `2026-08-19T00:00:00+02:00` sono
    **lo stesso giorno e due chiavi diverse**, quindi la parete risultava
    sempre vuota. Nessun test lo prendeva perche' scrittura e lettura, nelle
    prove, partivano dallo stesso fuso.

    **Il giorno resta quello di chi lo dichiara**, che e' l'intento di sempre:
    non si converte a UTC — chi parte alle due di notte scivolerebbe al giorno
    prima — si toglie soltanto l'offset dalla *chiave*, dopo aver preso
    l'anno-mese-giorno cosi' come li ha dichiarati chi manda.
    """
    return f"{day.year:04d}-{day.month:02d}-{day.day:02d}"


def _people_of(row: sqlite3.Row) -> int:
    """Quante persone dice una riga, **reggendo lo schema vecchio** (D280).

    `row["people"]` su una riga letta da un database creato prima della colonna
    solleva `IndexError`, e una schermata non deve rompersi per una migrazione:
    uno e' quel che se ne sa — c'e' stata una cordata, di grandezza ignota.
    """
    try:
        value = row["people"]
    except (IndexError, KeyError):
        return 1
    return max(int(value or 1), 1)


@dataclass(frozen=True, slots=True)
class CrowdingPlan:
    """Un piano anonimo, come sta sul server di zona (D213).

    **Non ha un autore, e non e' un campo dimenticato**: e' quel che rende
    questa tabella un conteggio invece di un registro di chi va dove.
    [user_tag] c'e' solo se chi l'ha mandato ha acceso «Pubblica nella
    Community», ed e' l'unica cosa che possa legare la riga a qualcuno.
    """

    row_id: str
    route: str
    wall: str
    day: datetime
    attack_from: datetime | None
    attack_to: datetime | None
    is_fallback: bool
    user_tag: str | None

    #: Quante persone e' la cordata (D280): **un numero, non dei nomi**.
    #:
    #: Uno per le righe posate prima che la colonna esistesse, che e' quel che
    #: se ne sa — c'e' stata una cordata, di grandezza ignota — e mai zero, che
    #: la farebbe sparire dal conteggio delle persone pur restando fra quelle
    #: delle cordate.
    people: int = 1


@dataclass(frozen=True, slots=True)
class DebugUser:
    """L'identita' minima resa visibile dalla console locale di sviluppo."""

    user_id: str
    user_tag: str
    email: str
    created_at: datetime
    active_sessions: int


@dataclass(frozen=True, slots=True)
class DebugActivity:
    """Una condivisione vista senza aprire il contenuto delle operazioni."""

    activity_id: str
    author_tag: str | None
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    return_deadline: datetime | None
    last_status: str | None
    member_count: int
    operation_count: int


@dataclass(frozen=True, slots=True)
class DebugOperation:
    """Metadati di una riga del log, sufficienti per capire il flusso."""

    activity_id: str
    seq: int
    kind: str
    actor_tag: str | None
    created_at: datetime
    payload_keys: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DebugOverview:
    """Fotografia read-only per la console di sviluppo locale."""

    generated_at: datetime
    users: tuple[DebugUser, ...]
    activities: tuple[DebugActivity, ...]
    recent_operations: tuple[DebugOperation, ...]
    active_sessions: int


def _suspension_key(path: str) -> bytes:
    """La chiave di `suspended_emails`, creata al primo avvio (D636).

    In memoria e' nuova a ogni `Store`: i test non hanno un file accanto.
    """
    if path == ":memory:":
        return secrets.token_bytes(32)
    key_file = Path(f"{path}{SUSPENSION_KEY_SUFFIX}")
    if not key_file.exists():
        # `x`: due processi che partono insieme non si sovrascrivono la chiave.
        try:
            with open(key_file, "xb") as created:
                created.write(secrets.token_bytes(32))
            os.chmod(key_file, 0o600)
        except FileExistsError:
            pass
    key = key_file.read_bytes()
    if len(key) != 32:
        raise RuntimeError(f"{key_file}: la chiave dei sospesi non e' di 32 byte")
    return key


#: Quante uscite **nuove** condivide un autore in un giorno UTC (D640). Ogni
#: uscita conta nell'affollamento: senza tetto, un account solo gonfiava una
#: parete aprendone a piacere. Rinnovare una condivisione non conta. E' il
#: seme: la console lo cambia (`parameters.SHARES_PER_DAY`).
SHARES_PER_DAY = 5


#: Quante carte Community vede una persona in un giorno (D635, B2): sfogliare
#: si', scaricare l'archivio in una chiamata no.
CARDS_PER_DAY = 200

#: Nel motivo e non in una colonna (come `ALONE_MARK`, S4): la proposta spenta
#: da una modifica all'avviso, distinta da una spesa.
CANCELLED_BY_EDIT_MARK = "[annullata da una modifica] "


# Le colonne di un avviso verso l'esterno: mai `image` (D725).
def _refuge_tag_of(alias: str) -> str:
    """Il tag di rifugio dell'utente [alias], **dal registro** (spec ruoli): il
    suo tag personale e' un altro. Fuori registro resta quello che ha."""
    return (
        f"COALESCE((SELECT MIN(r.tag) FROM refuge_registry AS r WHERE r.email = {alias}.email),"
        f" {alias}.user_tag)"
    )


_ANNOUNCEMENT_COLUMNS = (
    "id, seq, state, body_md, image_sha256, content_sha256, created_by, "
    "created_at, published_at, withdrawn_at"
)


class Registry(Enum):
    """I due registri con «Anche Utente» (spec ruoli 2026-11-17)."""

    refuge = "refuge_registry"
    company = "company_registry"


# «Anche Utente» in un upsert di registro (parametri: valore, valore o NULL).
# **Una casella nuova non eredita il ruolo di quella vecchia**: puro finche'
# l'Admin non accende (spec ruoli r.29-31), anche da file (D632).
_KEPT_USER_ROLE = (
    "CASE WHEN ? IS NOT NULL THEN excluded.user_role "
    "WHEN {table}.email <> excluded.email THEN 0 "
    "ELSE {table}.user_role END"
)


class Store:
    """The only place that talks to the database.

    Stesso confine di V6 sull'app: le query stanno in un posto solo, cosi' che
    le regole — la sequenza densa, l'idempotenza, la scadenza — si possano
    verificare guardando un file.
    """

    def __init__(self, path: str = ":memory:") -> None:
        # `check_same_thread=False` piu' un lock, e non uno dei due da solo.
        # Uvicorn esegue gli endpoint sincroni su un pool di thread, quindi la
        # connessione viene usata da thread diversi da quello che l'ha creata;
        # ma toglierlo e basta lascerebbe due richieste dentro la stessa
        # connessione nello stesso momento, che sqlite3 non garantisce. Il lock
        # le mette in fila.
        #
        # Non e' un compromesso: il carico e' per costruzione basso — un canale
        # con scadenza, non l'archivio di nessuno — e una connessione
        # serializzata e' piu' semplice di un pool da accordare con la
        # transazione `BEGIN IMMEDIATE` che la sequenza richiede.
        # **`timeout` e' il `busy_timeout`** (D623): quanto una scrittura aspetta
        # il lock d'un altro processo (API, console, backup) prima di fallire.
        self._db = sqlite3.connect(
            path, isolation_level=None, check_same_thread=False, timeout=BUSY_TIMEOUT_SECONDS
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        # **WAL** (D623): chi legge non blocca il COMMIT di chi scrive (R101).
        # Resta scritto nel file; `:memory:` lo ignora. Il backup usa `.backup`
        # (D493), che legge anche il `-wal`.
        self._db.execute("PRAGMA journal_mode = WAL")
        # **Quel che si cancella si azzera** (Codex c17-L1): senza, `user_id` e
        # date tolte restavano nelle pagine libere, e un backup rifaceva legami
        # che le migrazioni avevano sciolto.
        self._db.execute("PRAGMA secure_delete = ON")
        self._db.executescript(_SCHEMA)
        self._add_missing_columns()
        self._db.execute(_WEB_SNAPSHOTS_INDEX)
        self._lock = threading.RLock()
        # **Le cancellazioni d'account stanno anche fuori dal database** (D624):
        # un ripristino da backup riporterebbe chi ha chiesto di sparire. Il
        # file si rilegge a ogni avvio, e chi e' ricomparso si ricancella.
        self._forgotten = None if path == ":memory:" else f"{path}{FORGOTTEN_SUFFIX}"
        self._suspension_key = _suspension_key(path)
        self.replay_forgotten()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _email_mac(self, email: str) -> str:
        return hmac.new(self._suspension_key, email.encode(), hashlib.sha256).hexdigest()

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            yield self._db

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        """Una transazione che prende subito il lock in scrittura.

        `BEGIN IMMEDIATE` e non il default differito: la sequenza si legge e si
        scrive nella stessa transazione, e due push simultanee che leggessero
        entrambe lo stesso massimo assegnerebbero lo stesso numero a due
        operazioni diverse.
        """
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            else:
                # **Anche il COMMIT puo' fallire** ("database is locked"): senza
                # ROLLBACK la transazione resta aperta sull'unica connessione e
                # ogni `BEGIN IMMEDIATE` dopo fallisce, fino al riavvio (D618).
                try:
                    self._db.execute("COMMIT")
                except Exception:
                    if self._db.in_transaction:
                        self._db.execute("ROLLBACK")
                    raise

    # --- identita' --------------------------------------------------------

    def user_by_email(self, email: str) -> User | None:
        return self._user("SELECT * FROM users WHERE email = ?", (email,))

    def user_by_tag(self, user_tag: str) -> User | None:
        return self._user("SELECT * FROM users WHERE user_tag = ?", (user_tag,))

    def user_by_id(self, user_id: str) -> User | None:
        return self._user("SELECT * FROM users WHERE user_id = ?", (user_id,))

    def _user(self, sql: str, args: tuple[str, ...]) -> User | None:
        with self._read() as db:
            row = db.execute(sql, args).fetchone()
        if row is None:
            return None
        return User(
            user_id=row["user_id"],
            email=row["email"],
            user_tag=row["user_tag"],
            created_at=datetime.fromisoformat(row["created_at"]),
            tag_confirmed=row["tag_chosen_at"] is not None,
        )

    def create_user(
        self,
        *,
        user_id: str,
        email: str,
        user_tag: str,
        now: datetime,
        tag_chosen: bool = False,
    ) -> User:
        """Registra un'identita'. Lo `@userTag` e' unico: e' con quello che ci
        si invita.

        [tag_chosen] vale solo per il tag del registro dei rifugi (D442, D563):
        quello inventato dall'email non e' scelto da nessuno.
        """
        chosen_at = now.isoformat() if tag_chosen else None
        with self._write() as db:
            db.execute(
                "INSERT INTO users (user_id, email, user_tag, created_at, tag_chosen_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (user_id, email, user_tag, now.isoformat(), chosen_at),
            )
            # Una gestione nuova che entra per la prima volta riceve quel che
            # aveva la vecchia (D901, Codex c17-M3).
            for row in db.execute(
                "SELECT tag, handover_from FROM refuge_registry "
                "WHERE email = ? AND handover_from IS NOT NULL",
                (email.strip().lower(),),
            ).fetchall():
                _hand_over_refuge(db, row["handover_from"], user_id)
                _hand_over_refuge(db, _parked(row["tag"]), user_id, enquiries=False)
                db.execute(
                    "UPDATE refuge_registry SET handover_from = NULL WHERE tag = ?", (row["tag"],)
                )
            # **Chi torna da sospeso, torna sospeso** (D397, D636).
            mac = self._email_mac(email)
            kept = db.execute(
                "SELECT reason, suspended_by, suspended_at FROM suspended_emails "
                "WHERE email_mac = ?",
                (mac,),
            ).fetchone()
            if kept is not None:
                db.execute(
                    "INSERT INTO community_suspensions "
                    "(user_id, reason, suspended_by, suspended_at) VALUES (?, ?, ?, ?)",
                    (user_id, kept["reason"], kept["suspended_by"], kept["suspended_at"]),
                )
                db.execute("DELETE FROM suspended_emails WHERE email_mac = ?", (mac,))
        return User(
            user_id=user_id,
            email=email,
            user_tag=user_tag,
            created_at=now,
            tag_confirmed=tag_chosen,
        )

    def rename_user(
        self,
        *,
        user_id: str,
        user_tag: str,
        now: datetime | None = None,
        rest: timedelta | None = None,
    ) -> User:
        """Prende lo `@userTag` chiesto, o dice che e' gia' di qualcun altro (D145).

        L'unicita' la tiene **il database**, con il vincolo che c'e' da sempre, e
        non un `SELECT` seguito da un `UPDATE`: fra i due starebbe la finestra
        in cui due telefoni si prendono lo stesso tag, e sarebbe proprio il caso
        che questo endpoint esiste per non far succedere.

        **Un tag preso cosi' e' scelto** (D563): lo chiede chi lo usera', o lo
        assegna il registro.

        `rest` (D698, solo da `PUT /me/tag`): un tag lasciato da meno di `rest`
        lo riprende solo chi l'aveva, e quello lasciato ora entra a riposo.
        """
        moment = now or datetime.now(UTC)
        chosen_at = moment.isoformat()
        with self._write() as db:
            if rest is not None:
                resting = db.execute(
                    "SELECT user_id FROM resting_tags WHERE user_tag = ? AND released_at > ?",
                    (user_tag, (moment - rest).isoformat()),
                ).fetchone()
                if resting is not None and resting["user_id"] != user_id:
                    raise TagTaken(user_tag)
                # **Un solo tag a riposo per persona** (Codex c11 L3-6, D711):
                # cambiando a catena se ne tenevano riservati quanti si voleva.
                # Quello lasciato prima si libera adesso.
                db.execute("DELETE FROM resting_tags WHERE user_id = ?", (user_id,))
                db.execute(
                    "INSERT OR REPLACE INTO resting_tags (user_tag, user_id, released_at) "
                    "SELECT user_tag, user_id, ? FROM users WHERE user_id = ? AND user_tag != ?",
                    (chosen_at, user_id, user_tag),
                )
                db.execute("DELETE FROM resting_tags WHERE user_tag = ?", (user_tag,))
            try:
                db.execute(
                    "UPDATE users SET user_tag = ?, tag_chosen_at = ? WHERE user_id = ?",
                    (user_tag, chosen_at, user_id),
                )
            except sqlite3.IntegrityError as error:
                raise TagTaken(user_tag) from error

        renamed = self.user_by_id(user_id)
        if renamed is None:
            raise TagTaken(user_tag)
        return renamed

    def tag_resting(self, user_tag: str, now: datetime) -> bool:
        """Il tag e' a riposo (D698): non si da' a un nuovo arrivato."""
        with self._read() as db:
            return (
                db.execute(
                    "SELECT 1 FROM resting_tags WHERE user_tag = ? AND released_at > ?",
                    (user_tag, (now - TAG_REST).isoformat()),
                ).fetchone()
                is not None
            )

    def mark_tag_chosen(self, *, user_id: str, now: datetime) -> None:
        """Il tag che ha e' quello che vuole (D563): chi lo richiede uguale, o
        il rifugio che lo aveva gia' prima della colonna."""
        with self._write() as db:
            db.execute(
                "UPDATE users SET tag_chosen_at = ? WHERE user_id = ? AND tag_chosen_at IS NULL",
                (now.isoformat(), user_id),
            )

    def create_session(
        self, *, token_hash: str, user_id: str, now: datetime, expires_at: datetime
    ) -> None:
        with self._write() as db:
            db.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (token_hash, user_id, now.isoformat(), expires_at.isoformat()),
            )

    def session_user(self, token_hash: str, now: datetime) -> User | None:
        """Chi sta facendo questa richiesta, se la sessione e' ancora buona.

        La scadenza si controlla qui e non a fianco: una sessione scaduta che
        risponde comunque e' una sessione che non scade.
        """
        with self._read() as db:
            row = db.execute(
                "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        if row is None or datetime.fromisoformat(row["expires_at"]) <= now:
            return None
        return self.user_by_id(row["user_id"])

    def revoke_session(self, token_hash: str) -> None:
        with self._write() as db:
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def create_magic_link(
        self,
        *,
        code_hash: str,
        email: str,
        now: datetime,
        expires_at: datetime,
        format: int = 2,
    ) -> None:
        """Scrive un codice nuovo, **con gli errori gia' fatti su questa email**.

        Un codice nuovo che ripartisse da zero ridarebbe a chi tira a indovinare
        cinque tentativi a ogni richiesta: il conto e' per email (D686).
        """
        with self._write() as db:
            db.execute(
                "INSERT INTO magic_links "
                "(code_hash, email, created_at, expires_at, attempts, format) "
                "VALUES (?, ?, ?, ?, (SELECT COALESCE(MAX(attempts), 0) FROM magic_links "
                "WHERE email = ? AND expires_at > ?), ?)",
                (
                    code_hash,
                    email,
                    now.isoformat(),
                    expires_at.isoformat(),
                    email,
                    now.isoformat(),
                    format,
                ),
            )

    def redeem_magic_link(
        self,
        *,
        email: str,
        matches: Callable[[int, str], bool],
        now: datetime,
        max_attempts: int,
        failures_since: datetime,
        failures_max: int,
    ) -> Redeemed:
        """Consuma un codice di [email] se [matches] ne riconosce uno vivo.

        [matches] riceve formato e impronta di ogni riga: l'impronta dipende
        dal formato, che per riga e' quello con cui il codice e' nato.

        Riuscito: si cancellano tutti i codici dell'email. Sbagliato: un errore
        in piu' su **tutti** i suoi codici vivi, che a [max_attempts] smettono
        di aprire ma **restano** fino alla scadenza — cancellarli azzererebbe
        il tetto per email di `magic_links_since`, e con lui il conto — e una
        riga in `login_code_failures`. Con [failures_max] errori da
        [failures_since], tutti insieme, **non si prova nemmeno** (D687).
        Lettura e scrittura nella stessa transazione: due tentativi insieme
        non contano per uno.
        """
        mac = self._email_mac(email)
        with self._write() as db:
            if _locked_in(db, mac, now):
                return Redeemed.throttled
            failed = db.execute(
                "SELECT COUNT(*) AS n FROM login_code_failures WHERE at > ?",
                (failures_since.isoformat(),),
            ).fetchone()["n"]
            if failed >= failures_max:
                return Redeemed.throttled
            rows = db.execute(
                "SELECT code_hash, format FROM magic_links "
                "WHERE email = ? AND expires_at > ? AND attempts < ?",
                (email, now.isoformat(), max_attempts),
            ).fetchall()
            if any(matches(row["format"], row["code_hash"]) for row in rows):
                db.execute("DELETE FROM magic_links WHERE email = ?", (email,))
                db.execute("DELETE FROM login_lockouts WHERE email_mac = ?", (mac,))
                return Redeemed.ok
            db.execute(
                "UPDATE magic_links SET attempts = attempts + 1 WHERE email = ? AND expires_at > ?",
                (email, now.isoformat()),
            )
            db.execute("INSERT INTO login_code_failures (at) VALUES (?)", (now.isoformat(),))
            reached = db.execute(
                "SELECT MAX(attempts) AS n FROM magic_links WHERE email = ? AND expires_at > ?",
                (email, now.isoformat()),
            ).fetchone()["n"]
            if reached is not None and reached >= max_attempts:
                _lock_in(db, mac, email, now)
            return Redeemed.wrong

    def login_locked(self, email: str, now: datetime) -> bool:
        """L'indirizzo e' chiuso adesso (D702)?"""
        with self._read() as db:
            return _locked_in(db, self._email_mac(email), now)

    def login_locked_until_unlocked(self, email: str) -> bool:
        """La chiusura e' all'ultimo gradino, senza scadenza (D702, D708)?"""
        with self._read() as db:
            row = db.execute(
                "SELECT locked_until FROM login_lockouts WHERE email_mac = ?",
                (self._email_mac(email),),
            ).fetchone()
        return row is not None and row["locked_until"] is None

    def permanent_login_lockouts(self) -> list[dict[str, str]]:
        """Le chiusure permanenti: l'elenco «Accessi bloccati» della console."""
        with self._read() as db:
            rows = db.execute(
                "SELECT email, locked_at FROM login_lockouts "
                "WHERE locked_until IS NULL ORDER BY locked_at DESC"
            ).fetchall()
        return [{"email": row["email"], "locked_at": row["locked_at"]} for row in rows]

    def unlock_login(self, email: str) -> bool:
        """Toglie la chiusura e azzera la scala (D702d)."""
        with self._write() as db:
            return (
                db.execute(
                    "DELETE FROM login_lockouts WHERE email_mac = ?", (self._email_mac(email),)
                ).rowcount
                > 0
            )

    def login_lock_subject(self, email: str) -> str:
        """Il soggetto del registro per uno sblocco: l'impronta, non l'email (D702f)."""
        return f"login:{self._email_mac(email)[:16]}"

    def magic_links_since(self, email: str, since: datetime) -> int:
        """Quanti ne sono stati chiesti di recente per questa email.

        Serve a mettere un tetto: senza, chiunque puo' usare il server per
        riempire la casella di posta di qualcun altro.
        """
        with self._read() as db:
            row = db.execute(
                "SELECT COUNT(*) AS n FROM magic_links WHERE email = ? AND created_at > ?",
                (email, since.isoformat()),
            ).fetchone()
        return row["n"]

    def pending_magic_links_since(self, since: datetime) -> int:
        """Quanti link chiesti da [since] nessuno ha ancora usato, per tutti (R91)."""
        with self._read() as db:
            row = db.execute(
                "SELECT COUNT(*) AS n FROM magic_links WHERE created_at > ?",
                (since.isoformat(),),
            ).fetchone()
        return row["n"]

    # --- condivisione -----------------------------------------------------

    def share(
        self,
        activity_id: str,
        *,
        author_id: str,
        now: datetime,
        ttl: timedelta = DEFAULT_TTL,
    ) -> SharedActivity:
        """Apre il canale, o ne rinnova la scadenza.

        Ricondividere non ricrea niente e **non cambia l'autore**: la paternita'
        e' di chi ha creato (D70), e un secondo `share` non e' il modo di
        passarla a qualcun altro.

        **Solo l'autore sposta la scadenza, e la regola sta nella `WHERE`**
        (D532c): il 403 di chi chiama arriva dopo il `COMMIT`, e un invitato
        che conosce l'id chiudeva o allungava il canale altrui.
        """
        if not ACTIVITY_ID.fullmatch(activity_id):
            raise BadActivityId(activity_id)
        with self._write() as db:
            closed = db.execute(
                "SELECT author_id FROM channel_tombstones WHERE activity_id = ?",
                (activity_id,),
            ).fetchone()
            if closed is not None and closed["author_id"] != author_id:
                raise NotTheAuthor(activity_id)
            known = db.execute(
                "SELECT 1 FROM shared_activities WHERE activity_id = ?", (activity_id,)
            ).fetchone()
            if known is None:
                day_start = datetime.combine(now.astimezone(UTC).date(), datetime.min.time(), UTC)
                today = db.execute(
                    "SELECT COUNT(*) FROM shared_activities WHERE author_id = ? AND created_at >= ?",
                    (author_id, day_start.isoformat()),
                ).fetchone()[0]
                if today >= _parameter(db, parameters.SHARES_PER_DAY, SHARES_PER_DAY):
                    raise ShareQuotaReached(author_id)
            db.execute(
                """
                INSERT INTO shared_activities (activity_id, author_id, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (activity_id) DO UPDATE SET expires_at = excluded.expires_at
                WHERE shared_activities.author_id = excluded.author_id
                """,
                (activity_id, author_id, now.isoformat(), (now + ttl).isoformat()),
            )
        shared = self.shared(activity_id)
        if shared is None:  # pragma: no cover — appena inserita
            raise NotShared(activity_id)
        return shared

    def shared(self, activity_id: str) -> SharedActivity | None:
        with self._read() as db:
            row = db.execute(
                "SELECT * FROM shared_activities WHERE activity_id = ?", (activity_id,)
            ).fetchone()
        if row is None:
            return None
        return SharedActivity(
            activity_id=row["activity_id"],
            author_id=row["author_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            expires_at=datetime.fromisoformat(row["expires_at"]),
            revoked_at=(datetime.fromisoformat(row["revoked_at"]) if row["revoked_at"] else None),
        )

    def is_participant(self, activity_id: str, user_id: str) -> bool:
        """Chi puo' leggere questo canale: l'autore e chi e' stato invitato.

        Chi se n'e' andato non legge piu'. Sapere cosa fa oggi una cordata a cui
        non appartieni piu' non e' una cosa che l'app deve concedere per inerzia.
        """
        shared = self.shared(activity_id)
        if shared is None:
            return False
        if shared.author_id == user_id:
            return True

        with self._read() as db:
            row = db.execute(
                "SELECT left_at FROM activity_members WHERE activity_id = ? AND user_id = ?",
                (activity_id, user_id),
            ).fetchone()
        return row is not None and row["left_at"] is None

    def is_refuge_member(self, activity_id: str, user_id: str) -> bool:
        """Se [user_id] sta in questa uscita **come rifugio** (spec ruoli, D198)."""
        with self._read() as db:
            row = db.execute(
                "SELECT as_refuge FROM activity_members WHERE activity_id = ? AND user_id = ?",
                (activity_id, user_id),
            ).fetchone()
        return bool(row and row["as_refuge"])

    def _add_missing_columns(self) -> None:
        """Aggiunge le colonne che uno schema piu' vecchio non ha.

        Il server non ha un sistema di migrazioni e non ne serve uno: il
        database e' un canale con scadenza, non un archivio (ADR 0002), e nel
        caso peggiore si butta. Ma buttarlo a ogni colonna nuova costerebbe le
        condivisioni aperte di chi sta provando l'app in quel momento.
        """
        links = {
            row["name"] for row in self._db.execute("PRAGMA table_info(magic_links)").fetchall()
        }
        if "format" not in links:
            # Dal gettone al codice (D686, D687): la tabella si rifa' invece di
            # migrare. Le sue righe vivono 15 minuti, e un gettone vecchio non
            # e' un codice: chi l'aveva chiesto ne chiede un altro.
            self._db.execute("DROP TABLE magic_links")
            self._db.executescript(
                "CREATE TABLE magic_links ("
                " id INTEGER PRIMARY KEY, code_hash TEXT NOT NULL, email TEXT NOT NULL,"
                " created_at TEXT NOT NULL, expires_at TEXT NOT NULL,"
                " attempts INTEGER NOT NULL DEFAULT 0, format INTEGER NOT NULL DEFAULT 2);"
                "CREATE INDEX IF NOT EXISTS magic_links_by_email"
                " ON magic_links (email, created_at);"
            )

        users = {row["name"] for row in self._db.execute("PRAGMA table_info(users)").fetchall()}
        if "tag_chosen_at" not in users:
            # `NULL` per tutti (D563): di chi c'era prima non si sa se il tag
            # l'avesse scelto. Al prossimo accesso gli si chiede, e chi l'aveva
            # scelto lo riscrive e passa — e' gia' suo.
            self._db.execute("ALTER TABLE users ADD COLUMN tag_chosen_at TEXT")

        columns = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(activity_members)").fetchall()
        }
        if "read_only" not in columns:
            self._db.execute(
                "ALTER TABLE activity_members ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0"
            )
        if "delivered_seq" not in columns:
            # Zero per tutti: di quel che e' stato consegnato prima che questa
            # colonna esistesse non si sa niente, e **dire di no e' il ripiego
            # giusto** — al peggio una condivisione resta in piedi la settimana
            # del tetto invece di sparire subito. Il contrario butterebbe roba
            # che nessuno ha letto.
            self._db.execute(
                "ALTER TABLE activity_members ADD COLUMN delivered_seq INTEGER NOT NULL DEFAULT 0"
            )
        if "delivered_at" not in columns:
            self._db.execute("ALTER TABLE activity_members ADD COLUMN delivered_at TEXT")
        if "declined_at" not in columns:
            # `NULL` per tutti: di chi aveva rifiutato prima che questa colonna
            # esistesse il server non sa niente, e l'invito gli tornera' una
            # volta sola — la prima risposta dopo l'aggiornamento la scrive.
            self._db.execute("ALTER TABLE activity_members ADD COLUMN declined_at TEXT")

        operators = {
            row["name"] for row in self._db.execute("PRAGMA table_info(operators)").fetchall()
        }
        if "revoked_at" not in operators:
            # `NULL` per tutti: chi c'era prima di questa colonna e' in servizio,
            # ed e' il ripiego giusto — il contrario chiuderebbe fuori dalla
            # console ogni operatore esistente, compreso l'unico Admin.
            self._db.execute("ALTER TABLE operators ADD COLUMN revoked_at TEXT")

        proposals = {
            row["name"] for row in self._db.execute("PRAGMA table_info(proposals)").fetchall()
        }
        if "action" not in proposals:
            # `NULL` per le vecchie (D615a): un `roles_assign` senza gesto non
            # si spende piu', e si rifa' la cerimonia.
            self._db.execute("ALTER TABLE proposals ADD COLUMN action TEXT")

        # D533a: i sigilli delle due pubbliche. Righe di pochi minuti, quindi
        # `NULL` per quelle vecchie basta: il telefono e il browser le
        # rifiutano, e si rifa' il QR.
        # D676: la pubblica del telefono annunciata prima della busta.
        for table, column in (
            ("web_pairings", "browser_mac"),
            ("web_snapshots", "device_mac"),
            ("web_pairings", "device_pub"),
            ("web_pairings", "device_mac"),
            ("web_pairings", "device_user_id"),
        ):
            present = {
                row["name"] for row in self._db.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if column not in present:
                self._db.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")

        showcase = {
            row["name"] for row in self._db.execute("PRAGMA table_info(showcase_items)").fetchall()
        }
        if "image_sha256" not in showcase:
            # `NULL` per tutte: delle immagini pubblicate prima di questa
            # colonna non si conosce l'impronta, e **dire «non lo so» e' il
            # ripiego giusto** — il device le riscarica una volta e poi le
            # confronta come le altre. Inventare un'impronta le farebbe
            # credere aggiornate senza che nessuno le abbia verificate.
            self._db.execute("ALTER TABLE showcase_items ADD COLUMN image_sha256 TEXT")
        if "company_tag" not in showcase:
            # `NULL` per tutte: quel che c'era prima di D461 l'ha pubblicato
            # l'Admin da console, e **non e' di nessuna azienda**. Attribuirle
            # a qualcuno darebbe a un'azienda il potere di ritirare voci che
            # non ha scritto.
            self._db.execute("ALTER TABLE showcase_items ADD COLUMN company_tag TEXT")

        # D832e-f: **seconda dichiarazione**, per i database che esistono gia'.
        categories = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(showcase_categories)").fetchall()
        }
        if "company_tag" not in categories:
            self._db.execute("ALTER TABLE showcase_categories ADD COLUMN company_tag TEXT")
        for table, present in (("showcase_categories", categories), ("showcase_items", showcase)):
            if "admin_off" not in present:
                # 0 per tutte: prima di D832 a spegnere era solo l'Admin, ma
                # nessuna riga era di un'azienda, quindi nessuna da proteggere.
                self._db.execute(
                    f"ALTER TABLE {table} ADD COLUMN admin_off INTEGER NOT NULL DEFAULT 0"
                )
        registry = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(company_registry)").fetchall()
        }
        if "kinds" not in registry:
            self._db.execute(
                "ALTER TABLE company_registry ADD COLUMN kinds TEXT NOT NULL DEFAULT ''"
            )
        for table in ("refuge_registry", "company_registry"):
            columns = {
                row["name"] for row in self._db.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if "user_role" not in columns:
                self._db.execute(
                    f"ALTER TABLE {table} ADD COLUMN user_role INTEGER NOT NULL DEFAULT 0"
                )
        members = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(activity_members)").fetchall()
        }
        if "as_refuge" not in members:
            self._db.execute(
                "ALTER TABLE activity_members ADD COLUMN as_refuge INTEGER NOT NULL DEFAULT 0"
            )
            # **Chi era gia' in cordata da rifugio resta ridotto** (D198): prima
            # il filtro guardava il tag, e senza questa riga i rifugi gia' dentro
            # al deploy leggerebbero il log intero. Solo quando la colonna nasce,
            # e **solo per tag**, come il filtro di prima: chi ha la mail del
            # registro e un altro tag era persona, e persona resta.
            self._db.execute(
                """
                UPDATE activity_members SET as_refuge = 1
                 WHERE user_id IN (
                    SELECT u.user_id FROM users u
                      JOIN refuge_registry r ON r.tag = u.user_tag
                 )
                """
            )

        shared = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(shared_activities)").fetchall()
        }
        for column in ("return_deadline", "last_status"):
            if column not in shared:
                self._db.execute(f"ALTER TABLE shared_activities ADD COLUMN {column} TEXT")
        if "last_seq" not in shared:
            # Dalle righe che ci sono **e dalle consegne** (D615b): un canale
            # che ha gia' perso le righe di un account cancellato ha i cursori
            # oltre l'ultima riga rimasta.
            self._db.execute(
                "ALTER TABLE shared_activities ADD COLUMN last_seq INTEGER NOT NULL DEFAULT 0"
            )
            self._db.execute(
                "UPDATE shared_activities SET last_seq = MAX("
                "COALESCE((SELECT MAX(seq) FROM operations o "
                "WHERE o.activity_id = shared_activities.activity_id), 0), "
                "COALESCE((SELECT MAX(delivered_seq) FROM activity_members m "
                "WHERE m.activity_id = shared_activities.activity_id), 0))"
            )

        profiles = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(community_profiles)").fetchall()
        }
        if "rating" not in profiles:
            # Senza default: chi era iscritto prima di D242 non ha una media, e
            # NULL e' esattamente quel che significa — "non abbastanza uscite
            # per dire". Al primo profilo che risale il numero arriva da solo.
            self._db.execute("ALTER TABLE community_profiles ADD COLUMN rating REAL")
        if "rating_count" not in profiles:
            self._db.execute(
                "ALTER TABLE community_profiles ADD COLUMN rating_count INTEGER NOT NULL DEFAULT 0"
            )

        likes = {
            row["name"] for row in self._db.execute("PRAGMA table_info(community_likes)").fetchall()
        }
        if "delivered_at" not in likes:
            # NULL per tutti, cioe' **non consegnato**: dei match nati prima di
            # questa colonna non si sa se i due telefoni li avessero presi, e
            # dire di no e' il ripiego giusto — al peggio restano in piedi
            # trenta giorni in piu'. Il contrario cancellerebbe subito match che
            # nessuno dei due ha ancora scaricato.
            self._db.execute("ALTER TABLE community_likes ADD COLUMN delivered_at TEXT")

        # La prima consegna, in attesa della conferma (D693). NULL per le righe
        # di prima: non sono ancora state offerte con la regola nuova.
        for table in (
            "community_likes",
            "community_card_refreshes",
            "community_rematch_requests",
        ):
            columns = {
                row["name"] for row in self._db.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if "offered_at" not in columns:
                self._db.execute(f"ALTER TABLE {table} ADD COLUMN offered_at TEXT")

        # D896 (Codex c16-M1): il conto degli invii all'ora esatta e le note
        # con l'istante si appaiavano. Il conto vecchio se ne va (al piu' un
        # giorno di tetto perso); le note tengono solo il giorno.
        self._db.execute("DROP TABLE IF EXISTS route_note_sends")
        registry = {
            row["name"] for row in self._db.execute("PRAGMA table_info(refuge_registry)").fetchall()
        }
        if "handover_from" not in registry:
            self._db.execute("ALTER TABLE refuge_registry ADD COLUMN handover_from TEXT")

        # Codex c17-M1/L1: il conto col rowid si rifa' senza (al piu' un giorno
        # di tetto perso), e le pagine liberate si riscrivono con `VACUUM`.
        counts = self._db.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'route_note_counts'"
        ).fetchone()
        if counts is not None and "WITHOUT ROWID" not in counts["sql"].upper():
            self._db.execute("DROP TABLE route_note_counts")
            self._db.execute(
                "CREATE TABLE route_note_counts ("
                "user_id TEXT NOT NULL REFERENCES users(user_id), "
                "day TEXT NOT NULL, sent INTEGER NOT NULL, "
                "PRIMARY KEY (user_id, day)) WITHOUT ROWID"
            )
            self._db.execute("VACUUM")
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self._db.execute(
            "UPDATE route_notes SET created_at = substr(created_at, 1, 10) "
            "WHERE length(created_at) > 10"
        )

        plans = {
            row["name"] for row in self._db.execute("PRAGMA table_info(crowding_plans)").fetchall()
        }
        if "people" not in plans:
            # Uno per le righe posate prima di D280: di quelle si sa che una
            # cordata c'e' stata, non quanto grande. **Zero le cancellerebbe**
            # dal conteggio delle persone pur lasciandole fra le cordate, cioe'
            # due cifre che si contraddicono sulla stessa riga.
            self._db.execute(
                "ALTER TABLE crowding_plans ADD COLUMN people INTEGER NOT NULL DEFAULT 1"
            )

        photos = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(community_photos)").fetchall()
        }
        if "share_key" in photos:
            # **La chiave in chiaro se ne va, e con lei le riservate che apriva**
            # (D633, R112): chi ha letto il database le aprirebbe ancora, e
            # senza chiave non si consegnano. Il telefono le ricifra con chiavi
            # nuove alla prossima pubblicazione.
            self._db.execute(
                "DELETE FROM community_photos WHERE position != ?", (PUBLIC_PHOTO_POSITION,)
            )
            self._db.execute("ALTER TABLE community_photos DROP COLUMN share_key")
        if "key_id" not in photos:
            self._db.execute("ALTER TABLE community_photos ADD COLUMN key_id TEXT")

        profiles = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(community_profiles)").fetchall()
        }
        if "public_key" not in profiles:
            self._db.execute("ALTER TABLE community_profiles ADD COLUMN public_key TEXT")
        if "style" not in profiles:
            self._db.execute("ALTER TABLE community_profiles ADD COLUMN style TEXT")
        if "medals" not in profiles:
            self._db.execute("ALTER TABLE community_profiles ADD COLUMN medals TEXT")

        snapshots = {
            row["name"] for row in self._db.execute("PRAGMA table_info(web_snapshots)").fetchall()
        }
        # NULL per le buste posate prima di D315, cioe' **irraggiungibili**:
        # nessun appaiamento le nomina, e scadono da se' entro l'ora. Un default
        # qualunque sarebbe un appaiamento che apre la busta di qualcuno.
        for column in ("pairing_id", "device_pub"):
            if column not in snapshots:
                self._db.execute(f"ALTER TABLE web_snapshots ADD COLUMN {column} TEXT")
        # D743: il testimone. NULL sulle buste di prima = testimone al telefono,
        # che e' lo stato in cui ogni sessione nasce.
        for column, kind in (
            ("browser_token", "TEXT"),
            ("baton", "TEXT"),
            ("baton_at", "TEXT"),
            ("edits_blob", "BLOB"),
            ("edits_nonce", "BLOB"),
            ("edits_mac", "BLOB"),
        ):
            if column not in snapshots:
                self._db.execute(f"ALTER TABLE web_snapshots ADD COLUMN {column} {kind}")

        enquiries = {
            row["name"] for row in self._db.execute("PRAGMA table_info(enquiries)").fetchall()
        }
        # NULL per le domande gia' in volo quando D450 e' arrivata: di quelle il
        # rifugio non ha detto niente sull'acqua ne' sul locale invernale, e un
        # default direbbe una cosa che nessuno ha detto. `info_updated_at` NULL
        # vuol dire «risposta scritta a mano, adesso», che e' quel che erano.
        for column, kind in (
            ("water", "INTEGER"),
            ("winter_room", "INTEGER"),
            ("info_updated_at", "TEXT"),
            ("winter_beds", "INTEGER"),
        ):
            if column not in enquiries:
                self._db.execute(f"ALTER TABLE enquiries ADD COLUMN {column} {kind}")

    def is_read_only(self, activity_id: str, user_id: str) -> bool:
        """Se questa persona e' stata solo notificata, e quindi non scrive (D98).

        L'autore non lo e' mai, qualunque cosa dica la tabella: notificare se
        stessi non deve poter chiudere fuori chi ha scritto il piano.

        **Nemmeno chi ha un invito lo e'**, e questa e' la meta' che mancava.
        `read_only` dice «avvisato»; `invited_at` dice «chiamato in cordata», e
        sono due cose che possono valere insieme — l'autore avvisa un compagno e
        poi lo invita, che e' l'ordine naturale se prima non era sicuro di
        volerlo. Guardando il solo `read_only`, quella persona **non poteva piu'
        entrare**: `member_joined` cadeva su un 403, quindi la riga non si
        aggiornava mai, quindi il divieto non si toglieva — un nodo che nessun
        gesto dell'utente poteva sciogliere, e le sue operazioni restavano
        ferme in coda per sempre.

        **Non e' un permesso che il client si prende**: l'invito lo emette
        l'autore, e `invited_at` lo scrive il server. Chi e' stato solo
        avvisato non ha quella data, e resta in lettura come D98 vuole — «un
        avviso che si puo' trasformare in adesione con una richiesta scritta a
        mano non sarebbe un avviso».
        """
        shared = self.shared(activity_id)
        if shared is not None and shared.author_id == user_id:
            return False

        with self._read() as db:
            row = db.execute(
                "SELECT read_only, invited_at FROM activity_members "
                "WHERE activity_id = ? AND user_id = ?",
                (activity_id, user_id),
            ).fetchone()
        if row is None:
            return False
        return bool(row["read_only"]) and row["invited_at"] is None

    def unconfirmed(self, user_id: str, now: datetime) -> list[str]:
        """Le attivita' di cui il server **non ha ricevuto notizie** (D7).

        Il rientro limite e' passato, l'ultimo stato che il dispositivo ha
        detto e' "avviata", e da allora non e' arrivato altro. Non vuol dire
        "e' successo qualcosa": vuol dire **il telefono non parla**, che e'
        precisamente lo scenario in cui il device non puo' dirlo da solo — ed
        e' per questo che il sensore e' doppio e la decisione resta una sola,
        umana (D5, L1).

        Solo per chi partecipa: sapere che una cordata a cui non appartieni non
        e' rientrata non e' una cosa che questo server racconta.
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT s.activity_id AS activity_id
                  FROM shared_activities AS s
                 WHERE s.return_deadline IS NOT NULL
                   AND s.return_deadline < ?
                   AND s.last_status = 'started'
                   AND s.revoked_at IS NULL
                   AND s.expires_at > ?
                   AND (
                        s.author_id = ?
                     OR EXISTS (
                            SELECT 1 FROM activity_members AS m
                             WHERE m.activity_id = s.activity_id
                               AND m.user_id     = ?
                               AND m.left_at     IS NULL
                        )
                   )
                 ORDER BY s.return_deadline
                """,
                (now.isoformat(), now.isoformat(), user_id, user_id),
            ).fetchall()

        return [row["activity_id"] for row in rows]

    def notifications(self, user_id: str, now: datetime) -> list[Invitation]:
        """Di cosa sono stato avvisato.

        Stessa forma degli inviti perche' e' la stessa domanda — "esiste
        qualcosa che mi riguarda e di cui non so niente?" — ma **senza risposta
        da dare**: chi riceve un avviso non entra e non rifiuta, lo legge. Per
        questo qui non c'e' nessun filtro su `joined_at`.

        **La data e' quella che c'e'** (D379). L'avviso di D98 scrive
        `joined_at`; chi e' arrivato qui **rifiutando un invito** non ce l'ha —
        non e' mai entrato — e ha solo `invited_at`. Leggere la sola `joined_at`
        avrebbe fatto saltare `fromisoformat` su un `None`, cioe' rotto
        `/notifications` **per intero** a chiunque avesse un rifiuto in
        elenco: un caso solo che fa il silenzio di tutti (D372).
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT m.activity_id   AS activity_id,
                       COALESCE(m.joined_at, m.invited_at) AS invited_at,
                       s.author_id     AS author_id,
                       u.user_tag      AS author_tag
                  FROM activity_members  AS m
                  JOIN shared_activities AS s ON s.activity_id = m.activity_id
                  LEFT JOIN users        AS u ON u.user_id = s.author_id
                 WHERE m.user_id    = ?
                   AND m.read_only  = 1
                   AND m.left_at    IS NULL
                   AND s.revoked_at IS NULL
                   AND s.expires_at > ?
                 ORDER BY COALESCE(m.joined_at, m.invited_at)
                """,
                (user_id, now.isoformat()),
            ).fetchall()

        return [
            Invitation(
                activity_id=row["activity_id"],
                author_id=row["author_id"],
                author_tag=row["author_tag"] or "",
                invited_at=datetime.fromisoformat(row["invited_at"]),
            )
            for row in rows
        ]

    def left_at(self, activity_id: str, user_id: str) -> str | None:
        """Quando [user_id] e' uscito dalla cordata, o `None` se non ne e' uscito
        (D697: chi e' uscito si reinvita con un invito nuovo)."""
        with self._read() as db:
            row = db.execute(
                "SELECT left_at FROM activity_members WHERE activity_id = ? AND user_id = ?",
                (activity_id, user_id),
            ).fetchone()
        return None if row is None else row["left_at"]

    def pending_invitations(self, user_id: str, now: datetime) -> list[Invitation]:
        """Gli inviti a cui questa persona non ha ancora risposto.

        E' il pezzo che rende scopribile una condivisione: chi viene invitato non
        ha niente sul telefono che parli di quell'attivita', nemmeno il suo
        identificatore, e senza questa domanda non avrebbe modo di sapere che
        esiste.

        Non ancora risposto vuol dire **ne' entrato ne' uscito**: rispondere e'
        emettere `member_joined` o `member_left`, e da quel momento l'invito
        smette di essere in sospeso. Un canale scaduto o chiuso non compare —
        invitare a un'attivita' che non c'e' piu' non e' un invito.

        **Porta il piano** (D216), letto dal log e non da una copia: e' la
        stessa fotografia che scende dal canale a chi e' gia' in cordata, e
        tenerne una seconda accanto vorrebbe dire due verita' che possono
        divergere. Chi non ha ancora risposto legge **solo questa**, e nessuna
        delle righe che vengono dopo: il resto del canale resta chiuso finche'
        non entra (S1, `is_participant`).
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT m.activity_id   AS activity_id,
                       m.invited_at    AS invited_at,
                       s.author_id     AS author_id,
                       u.user_tag      AS author_tag
                  FROM activity_members  AS m
                  JOIN shared_activities AS s ON s.activity_id = m.activity_id
                  LEFT JOIN users        AS u ON u.user_id = s.author_id
                 WHERE m.user_id    = ?
                   AND m.invited_at   IS NOT NULL
                   AND m.joined_at    IS NULL
                   AND m.left_at      IS NULL
                   AND m.declined_at  IS NULL
                   AND s.revoked_at IS NULL
                   AND s.expires_at > ?
                 ORDER BY m.invited_at
                """,
                (user_id, now.isoformat()),
            ).fetchall()

            if not rows:
                return []

            # Interpolati solo dei `?`, mai un valore: quanti segnaposto
            # servano dipende da quanti inviti ci sono, e i dati passano tutti
            # dai parametri.
            placeholders = ",".join("?" * len(rows))
            plans = {
                row["activity_id"]: row["payload"]
                for row in db.execute(
                    f"""
                    SELECT o.activity_id AS activity_id, o.payload AS payload
                      FROM operations AS o
                     WHERE o.kind IN (?, ?)
                       AND o.seq = (
                            SELECT MAX(seq) FROM operations
                             WHERE activity_id = o.activity_id AND kind IN (?, ?)
                       )
                       AND o.activity_id IN ({placeholders})
                    """,
                    (
                        OperationKind.activity_shared.value,
                        OperationKind.plan_updated.value,
                        OperationKind.activity_shared.value,
                        OperationKind.plan_updated.value,
                        *(row["activity_id"] for row in rows),
                    ),
                ).fetchall()
            }

        return [
            Invitation(
                activity_id=row["activity_id"],
                author_id=row["author_id"],
                # Un autore senza riga in `users` non e' un caso che si possa
                # produrre oggi, ma il tag e' quel che si mostra a schermo: se
                # mancasse, meglio un invito senza nome che nessun invito.
                author_tag=row["author_tag"] or "",
                invited_at=datetime.fromisoformat(row["invited_at"]),
                plan=_plan_of(plans.get(row["activity_id"])),
            )
            for row in rows
        ]

    # --- consegna (D202) ---------------------------------------------------

    def delivered(
        self,
        activity_id: str,
        *,
        user_id: str,
        up_to_seq: int,
        now: datetime,
    ) -> None:
        """Segna fin dove questo destinatario ha letto.

        **Non torna mai indietro.** Un telefono che rilegge il canale dall'inizio
        — reinstallato, database rifatto — non deve poter cancellare la ricevuta
        di quel che aveva gia' preso: `MAX` e non un assegnamento, altrimenti
        una rilettura da zero riaprirebbe una condivisione pronta a chiudersi.

        Solo per chi e' **nella tabella**: l'autore non ci sta, e non deve —
        e' lui a condividere, e aspettare che "consegni a se stesso" terrebbe
        aperto per sempre un canale che ha gia' raggiunto tutti.
        """
        with self._write() as db:
            db.execute(
                """
                UPDATE activity_members
                   SET delivered_seq = MAX(delivered_seq, ?),
                       delivered_at  = ?
                 WHERE activity_id = ? AND user_id = ?
                """,
                (up_to_seq, now.isoformat(), activity_id, user_id),
            )

    def fully_delivered(self, activity_id: str) -> bool:
        """Se ogni destinatario ha ricevuto tutto quel che c'e' (D202).

        Chi se n'e' andato non conta: non gli spetta piu' niente, e aspettarlo
        terrebbe in piedi il canale per qualcuno che non lo leggera' mai.

        **Un canale senza destinatari non e' consegnato**: e' condiviso e basta,
        e per quello vale la scadenza di sempre. Restituire `True` lo farebbe
        sparire un istante dopo il `share`, prima che l'autore faccia in tempo a
        invitare qualcuno.
        """
        with self._read() as db:
            row = db.execute(
                """
                SELECT COUNT(*) AS targets,
                       COALESCE(MIN(m.delivered_seq), 0) AS lowest
                  FROM activity_members AS m
                 WHERE m.activity_id = ? AND m.left_at IS NULL
                """,
                (activity_id,),
            ).fetchone()
            if row["targets"] == 0:
                return False

            last = db.execute(
                "SELECT COALESCE(MAX(seq), 0) AS last FROM operations WHERE activity_id = ?",
                (activity_id,),
            ).fetchone()["last"]

        # Niente da consegnare non e' consegna fatta: un canale aperto e ancora
        # muto non ha raggiunto nessuno.
        return last > 0 and row["lowest"] >= last

    # --- affollamento (D201) -----------------------------------------------

    def warn_crowding(
        self,
        *,
        notice_id: str,
        refuge_id: str,
        recipient_id: str,
        route: str,
        wall: str,
        day: datetime,
        on_target: int,
        on_fallback: int,
        now: datetime,
    ) -> None:
        """Manda l'avviso a una persona.

        `notice_id` deterministico da chi chiama: rimandarlo sulla stessa via
        e lo stesso giorno **aggiorna** invece di accumulare. Un rifugio che
        guarda tre volte e preme tre volte non deve riempire il telefono di
        nessuno con tre righe che dicono la stessa cosa con numeri diversi —
        l'ultima e' quella buona.
        """
        with self._write() as db:
            db.execute(
                """
                INSERT INTO crowding_notices
                    (notice_id, refuge_id, recipient_id, sent_at,
                     route, wall, day, on_target, on_fallback)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (notice_id) DO UPDATE SET
                    sent_at     = excluded.sent_at,
                    on_target   = excluded.on_target,
                    on_fallback = excluded.on_fallback
                """,
                (
                    notice_id,
                    refuge_id,
                    recipient_id,
                    now.isoformat(),
                    route,
                    wall,
                    day.isoformat(),
                    on_target,
                    on_fallback,
                ),
            )

    def share_between(self, member_id: str, author_id: str) -> bool:
        """Se [member_id] sta nel gruppo di un'uscita viva di [author_id].

        E' il permesso di parlargli (D201): un rifugio conta su quel che
        riceve, cioe' sulle uscite di chi lo ha messo nel proprio gruppo
        (D197), e puo' rimandare il conteggio **a quelle persone e a
        nessun'altra**. Senza, conoscere un tag basterebbe a raggiungere
        chiunque.

        Il controllo e' sul canale **vivo**: chi ha revocato o e' scaduto ha
        smesso di condividere, e con lui il rifugio non ha piu' niente in
        comune.
        """
        with self._read() as db:
            row = db.execute(
                """
                SELECT 1
                  FROM activity_members AS m
                  JOIN shared_activities AS s ON s.activity_id = m.activity_id
                 WHERE m.user_id     = ?
                   AND m.left_at     IS NULL
                   AND s.author_id   = ?
                   AND s.revoked_at  IS NULL
                 LIMIT 1
                """,
                (member_id, author_id),
            ).fetchone()
        return row is not None

    def crowding_notices(self, recipient_id: str) -> list[CrowdingNotice]:
        """Gli avvisi arrivati a questa persona, il piu' vecchio per primo.

        **Solo i propri**: il filtro su `recipient_id` e' quel che impedisce a
        chiunque di leggere quanta gente e' attesa su una via a cui non va, e
        sta nella query (S1).
        """
        with self._read() as db:
            rows = db.execute(
                f"""
                SELECT n.*, {_refuge_tag_of("u")} AS refuge_tag
                  FROM crowding_notices AS n
                  JOIN users AS u ON u.user_id = n.refuge_id
                 WHERE n.recipient_id = ?
                 ORDER BY n.sent_at
                """,
                (recipient_id,),
            ).fetchall()

        return [
            CrowdingNotice(
                notice_id=row["notice_id"],
                refuge_tag=row["refuge_tag"],
                sent_at=datetime.fromisoformat(row["sent_at"]),
                route=row["route"],
                wall=row["wall"],
                day=datetime.fromisoformat(row["day"]),
                on_target=row["on_target"],
                on_fallback=row["on_fallback"],
            )
            for row in rows
        ]

    def purge_old_notices(self, now: datetime, *, ttl: timedelta = NOTICE_TTL) -> int:
        """Butta gli avvisi vecchi.

        Un avviso di affollamento vale per **una giornata**: quella. Dopo non
        e' un dato vecchio, e' un dato senza piu' oggetto — e il canale non e'
        l'archivio di nessuno (ADR 0002).
        """
        with self._write() as db:
            return db.execute(
                "DELETE FROM crowding_notices WHERE sent_at <= ?",
                ((now - ttl).isoformat(),),
            ).rowcount

    # --- affollamento: i piani anonimi (D213) -------------------------------

    def name_plans(self, activity_id: str, *, user_tag: str | None) -> None:
        """Attacca (o toglie) il nominativo alle righe di questa uscita.

        **Il conteggio non passa di qui**: le righe le forma il nodo leggendo
        il transito (D213), e questa funzione cambia soltanto una colonna.
        Spegnere l'interruttore rimette `NULL`, perche' un ripensamento deve
        poter tornare indietro — accendere una volta non e' per sempre.
        """
        with self._write() as db:
            db.execute(
                f"UPDATE crowding_plans SET user_tag = ? WHERE {_PLANS_OF}",
                (user_tag, *_plans_of(activity_id)),
            )

    def plans_on(self, *, route: str, wall: str, day: datetime) -> list[CrowdingPlan]:
        """I piani su una via, una parete e un giorno.

        Restituisce le righe **senza contarle**: il conteggio con la tolleranza
        di ±30' e' del dominio (`crowding.dart`), e rifarlo qui in SQL
        significherebbe tenerne due versioni che divergono al primo caso
        nuovo — con la seconda invisibile a chi legge la prima.
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT * FROM crowding_plans
                 WHERE route = ? AND wall = ? AND day = ?
                """,
                (route, wall, day_key(day)),
            ).fetchall()

        return [
            CrowdingPlan(
                row_id=row["row_id"],
                route=row["route"],
                wall=row["wall"],
                day=datetime.fromisoformat(row["day"]),
                attack_from=(
                    datetime.fromisoformat(row["attack_from"]) if row["attack_from"] else None
                ),
                attack_to=(datetime.fromisoformat(row["attack_to"]) if row["attack_to"] else None),
                is_fallback=bool(row["is_fallback"]),
                user_tag=row["user_tag"],
                people=_people_of(row),
            )
            for row in rows
        ]

    def purge_old_plans(self, now: datetime, *, ttl: timedelta = PLAN_TTL) -> int:
        """Butta i piani il cui giorno e' passato.

        **Si guarda `day`, non `sent_at`**: un piano mandato tre settimane
        prima parla lo stesso di quel giorno li', e contare dall'invio lo
        toglierebbe dal conteggio proprio mentre si avvicina il momento in cui
        serve. E' lo stesso errore che D202 evita contando la settimana
        dall'ultima riga scritta invece che dalla condivisione.
        """
        with self._write() as db:
            return db.execute(
                "DELETE FROM crowding_plans WHERE day <= ?",
                # **La stessa chiave della scrittura** (`day_key`): confrontare
                # un istante intero con chiavi che sono giorni nudi tornerebbe
                # sempre falso, e la spazzatura smetterebbe di spazzare senza
                # che niente lo dica.
                (day_key(now - ttl),),
            ).rowcount

    # --- informazioni del rifugio (D199) -----------------------------------

    def ask(
        self,
        *,
        enquiry_id: str,
        asker_id: str,
        refuge_id: str,
        now: datetime,
    ) -> Enquiry:
        """Chiede a un rifugio se e' aperto, e cosa.

        **Rifarla non produce una seconda domanda**: l'`enquiry_id` lo compone
        chi chiama a partire dalle due persone, quindi una richiesta ritentata
        su una rete che va e viene resta una richiesta sola. Riesumare la
        vecchia sarebbe pero' sbagliato quando ha gia' una risposta di ieri: in
        quel caso la domanda **riparte pulita**, altrimenti chi richiede
        stasera rileggerebbe i posti letto di ieri credendoli di oggi — che e'
        precisamente l'errore che D199 esiste per non far fare.
        """
        with self._write() as db:
            db.execute(
                """
                INSERT INTO enquiries (enquiry_id, asker_id, refuge_id, asked_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (enquiry_id) DO UPDATE SET
                    asked_at    = excluded.asked_at,
                    answered_at = NULL,
                    open        = NULL,
                    beds        = NULL,
                    hours       = NULL,
                    note        = NULL,
                    water       = NULL,
                    winter_room = NULL,
                    winter_beds = NULL,
                    info_updated_at = NULL
                """,
                (enquiry_id, asker_id, refuge_id, now.isoformat()),
            )

        asked = self.enquiry(enquiry_id)
        if asked is None:  # pragma: no cover — appena inserita
            raise NotShared(enquiry_id)
        return asked

    def answer(
        self,
        enquiry_id: str,
        *,
        refuge_id: str,
        open: bool,
        beds: int | None,
        hours: str | None,
        note: str | None,
        water: bool | None = None,
        winter_room: bool | None = None,
        winter_beds: int | None = None,
        info_updated_at: datetime | None = None,
        now: datetime,
    ) -> Enquiry | None:
        """Il rifugio risponde. None se quella domanda non e' sua o non c'e'.

        Il `WHERE refuge_id = ?` e' l'autorizzazione, e sta **nella query**
        (S1): un controllo fatto prima, in un `if`, lascerebbe fra i due la
        finestra in cui la riga cambia — e soprattutto sarebbe un controllo che
        il secondo punto d'ingresso puo' dimenticare.
        """
        with self._write() as db:
            changed = db.execute(
                """
                UPDATE enquiries
                   SET answered_at = ?, open = ?, beds = ?, hours = ?, note = ?,
                       water = ?, winter_room = ?, winter_beds = ?,
                       info_updated_at = ?
                 WHERE enquiry_id = ? AND refuge_id = ?
                """,
                (
                    now.isoformat(),
                    1 if open else 0,
                    beds,
                    hours,
                    note,
                    None if water is None else (1 if water else 0),
                    None if winter_room is None else (1 if winter_room else 0),
                    winter_beds,
                    None if info_updated_at is None else info_updated_at.isoformat(),
                    enquiry_id,
                    refuge_id,
                ),
            ).rowcount

        return self.enquiry(enquiry_id) if changed else None

    def enquiry(self, enquiry_id: str) -> Enquiry | None:
        rows = self._enquiries("WHERE e.enquiry_id = ?", (enquiry_id,))
        return rows[0] if rows else None

    def enquiries_for_refuge(self, refuge_id: str) -> list[Enquiry]:
        """Chi ha chiesto qualcosa a questo rifugio, la piu' vecchia per prima.

        **Anche quelle gia' risposte.** Un rifugio che ha risposto e vuole
        correggersi — sono arrivate due persone, i letti non sono piu' otto —
        deve poter ritrovare la domanda; toglierla dall'elenco appena risposta
        renderebbe la correzione impossibile.
        """
        return self._enquiries("WHERE e.refuge_id = ?", (refuge_id,))

    def enquiries_for_asker(self, asker_id: str) -> list[Enquiry]:
        """Cosa ho chiesto, e cosa mi e' stato risposto.

        Va **solo a chi ha chiesto** (D199): il filtro su `asker_id` e' quel
        che rende vera quella riga della decisione, e c'e' un test che chiede
        con il gettone di un terzo e non trova niente.
        """
        return self._enquiries("WHERE e.asker_id = ?", (asker_id,))

    def _enquiries(self, where: str, args: tuple[object, ...]) -> list[Enquiry]:
        with self._read() as db:
            rows = db.execute(
                f"""
                SELECT e.*,
                       asker.user_tag  AS asker_tag,
                       {_refuge_tag_of("refuge")} AS refuge_tag
                  FROM enquiries AS e
                  JOIN users AS asker  ON asker.user_id  = e.asker_id
                  JOIN users AS refuge ON refuge.user_id = e.refuge_id
                  {where}
                 ORDER BY e.asked_at
                """,
                args,
            ).fetchall()

        return [
            Enquiry(
                enquiry_id=row["enquiry_id"],
                asker_id=row["asker_id"],
                asker_tag=row["asker_tag"],
                refuge_id=row["refuge_id"],
                refuge_tag=row["refuge_tag"],
                asked_at=datetime.fromisoformat(row["asked_at"]),
                answered_at=_datetime_or_none(row["answered_at"]),
                open=None if row["open"] is None else bool(row["open"]),
                beds=row["beds"],
                hours=row["hours"],
                note=row["note"],
                water=None if row["water"] is None else bool(row["water"]),
                winter_room=(None if row["winter_room"] is None else bool(row["winter_room"])),
                winter_beds=row["winter_beds"],
                info_updated_at=_datetime_or_none(row["info_updated_at"]),
            )
            for row in rows
        ]

    def purge_expired_enquiries(self, now: datetime, *, ttl: timedelta = ENQUIRY_TTL) -> int:
        """Butta le domande piu' vecchie di [ttl].

        Il timer che fa sparire una risposta dallo schermo e' **del
        dispositivo** (D199) e non ha bisogno di questo. Questo serve all'altra
        meta': il server non deve tenersi per sempre chi ha chiesto cosa a chi.
        """
        with self._write() as db:
            return db.execute(
                "DELETE FROM enquiries WHERE asked_at <= ?",
                ((now - ttl).isoformat(),),
            ).rowcount

    # --- log --------------------------------------------------------------

    def append(
        self,
        activity_id: str,
        *,
        op_id: str,
        actor_id: str,
        kind: OperationKind,
        payload: dict[str, object],
        now: datetime,
        subject_id: str | None = None,
        from_member: bool = False,
    ) -> Operation:
        """Appende un'operazione, o restituisce quella gia' scritta con lo stesso
        [op_id].

        `from_member`: chi scrive arriva da `push`, e partecipazione e sola
        lettura (D98) si ricontrollano dentro la transazione.

        L'autorizzazione si applica **qui**, non nell'endpoint: S1 vuole il
        controllo a ogni richiesta, e un secondo punto d'ingresso che
        dimenticasse di chiamarlo sarebbe un buco che nessun test dell'endpoint
        troverebbe.
        """
        shared = self.shared(activity_id)
        if shared is None:
            raise NotShared(activity_id)
        if not shared.is_live(now):
            raise Revoked(activity_id)

        require_may_emit(
            kind,
            actor_id=actor_id,
            author_id=shared.author_id,
            subject_id=subject_id,
            payload=payload,
        )
        # Chi puo' scrivere, prima; cosa ha scritto, dopo (D158, 422).
        require_well_formed(kind, payload)

        with self._write() as db:
            # **I controlli di `push` si rifanno qui** (Codex ciclo 10, L3-6):
            # letti fuori, una revoca passata in mezzo lasciava scrivere
            # un'ultima operazione a chi era appena stato tolto.
            if from_member and actor_id != shared.author_id:
                member = db.execute(
                    "SELECT read_only, invited_at, left_at FROM activity_members "
                    "WHERE activity_id = ? AND user_id = ?",
                    (activity_id, actor_id),
                ).fetchone()
                if member is None or member["left_at"] is not None:
                    raise NotShared(activity_id)
                if member["read_only"] and member["invited_at"] is None:
                    raise Unauthorised(kind, actor_id)
            # **Partenza e rientro li dichiara chi e' in cordata** (D144, D254,
            # D634): aver ricevuto un invito non basta, e chi l'ha rifiutato non
            # c'era. Senza questo, un invitato muto spegneva `overdue` a tutti.
            if (
                kind is OperationKind.activity_status_set
                and actor_id != shared.author_id
                and not _in_party(db, activity_id, actor_id)
            ):
                raise Unauthorised(kind, actor_id)
            existing = db.execute(
                "SELECT * FROM operations WHERE activity_id = ? AND op_id = ?",
                (activity_id, op_id),
            ).fetchone()
            if existing is not None:
                # Ritentata: si restituisce quella di prima, con la sua sequenza.
                # Rifiutarla costringerebbe il client a distinguere "gia' fatta"
                # da "rifiutata", che sono due cose diverse solo per lui.
                # **Ma solo se e' la stessa**: stesso attore, stesso tipo.
                if existing["actor_id"] != actor_id or existing["kind"] != kind.value:
                    raise OpIdTaken(op_id)
                return _to_operation(existing, activity_id)

            last = db.execute(
                "SELECT seq, entry_hash FROM operations "
                "WHERE activity_id = ? ORDER BY seq DESC LIMIT 1",
                (activity_id,),
            ).fetchone()
            # **Dal contatore, non dall'ultima riga** (R94, D615b): le righe di
            # un account cancellato se ne vanno, i cursori dei compagni no — e
            # le consegne dicono fin dove sono arrivati.
            given = db.execute(
                "SELECT s.last_seq, (SELECT MAX(delivered_seq) FROM activity_members m "
                "WHERE m.activity_id = s.activity_id) AS reached "
                "FROM shared_activities s WHERE s.activity_id = ?",
                (activity_id,),
            ).fetchone()
            seq = (
                max(given["last_seq"], given["reached"] or 0, 0 if last is None else last["seq"])
                + 1
            )
            prev_hash = None if last is None else last["entry_hash"]
            db.execute(
                "UPDATE shared_activities SET last_seq = ? WHERE activity_id = ?",
                (seq, activity_id),
            )

            entry_hash = entry_digest(
                seq=seq,
                op_id=op_id,
                activity_id=activity_id,
                actor_id=actor_id,
                kind=kind,
                payload=payload,
                created_at=now,
                prev_hash=prev_hash,
            )

            db.execute(
                """
                INSERT INTO operations
                    (activity_id, seq, op_id, actor_id, kind, payload,
                     created_at, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    activity_id,
                    seq,
                    op_id,
                    actor_id,
                    kind.value,
                    json.dumps(payload, sort_keys=True, ensure_ascii=False),
                    now.isoformat(),
                    prev_hash,
                    entry_hash,
                ),
            )

            _apply_membership(db, activity_id, kind, subject_id, payload, now)
            _apply_watch(db, activity_id, kind, payload)
            _apply_crowding(db, activity_id, kind, payload, now)

            if kind is OperationKind.activity_revoked:
                db.execute(
                    "UPDATE shared_activities SET revoked_at = ? WHERE activity_id = ?",
                    (now.isoformat(), activity_id),
                )

        return Operation(
            seq=seq,
            op_id=op_id,
            activity_id=activity_id,
            actor_id=actor_id,
            kind=kind,
            payload=payload,
            created_at=now,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def since(self, activity_id: str, *, after_seq: int = 0) -> list[Operation]:
        """Tutto quel che e' successo dopo [after_seq], nell'ordine del server.

        E' l'intera sincronizzazione vista dal telefono che rientra in rete: non
        "cosa e' cambiato", ma "cosa mi sono perso". Dieci minuti offline sono
        dieci righe da rileggere, non uno stato da confrontare campo per campo.
        """
        with self._read() as db:
            rows = db.execute(
                "SELECT * FROM operations WHERE activity_id = ? AND seq > ? ORDER BY seq",
                (activity_id, after_seq),
            ).fetchall()
        return [_to_operation(row, activity_id) for row in rows]

    # --- diagnostica locale ---------------------------------------------

    def debug_overview(self, now: datetime, *, operation_limit: int = 30) -> DebugOverview:
        """Legge una fotografia minima del canale per il solo debug locale.

        Questo metodo non viene esposto da solo: l'endpoint HTTP che lo usa e'
        disponibile esclusivamente in `DEV_MODE` e da loopback. Qui restano le
        query, come per tutto il resto del database; non si restituiscono
        token, hash, posizione, ne' il valore dei payload delle operazioni.
        """
        with self._read() as db:
            user_rows = db.execute(
                """
                SELECT users.*, COUNT(sessions.token_hash) AS active_sessions
                FROM users
                LEFT JOIN sessions ON sessions.user_id = users.user_id
                    AND sessions.expires_at > ?
                GROUP BY users.user_id
                ORDER BY users.created_at DESC
                """,
                (now.isoformat(),),
            ).fetchall()
            activity_rows = db.execute(
                """
                SELECT shared_activities.*, users.user_tag AS author_tag,
                       COUNT(DISTINCT activity_members.user_id) AS member_count,
                       COUNT(DISTINCT operations.seq) AS operation_count
                FROM shared_activities
                LEFT JOIN users ON users.user_id = shared_activities.author_id
                LEFT JOIN activity_members
                    ON activity_members.activity_id = shared_activities.activity_id
                    AND activity_members.left_at IS NULL
                LEFT JOIN operations
                    ON operations.activity_id = shared_activities.activity_id
                GROUP BY shared_activities.activity_id
                ORDER BY shared_activities.expires_at ASC
                """
            ).fetchall()
            operation_rows = db.execute(
                """
                SELECT operations.*, users.user_tag AS actor_tag
                FROM operations
                LEFT JOIN users ON users.user_id = operations.actor_id
                ORDER BY operations.created_at DESC, operations.seq DESC
                LIMIT ?
                """,
                (operation_limit,),
            ).fetchall()
            active_sessions = db.execute(
                "SELECT COUNT(*) FROM sessions WHERE expires_at > ?", (now.isoformat(),)
            ).fetchone()[0]

        return DebugOverview(
            generated_at=now,
            users=tuple(
                DebugUser(
                    user_id=row["user_id"],
                    user_tag=row["user_tag"],
                    email=row["email"],
                    created_at=datetime.fromisoformat(row["created_at"]),
                    active_sessions=row["active_sessions"],
                )
                for row in user_rows
            ),
            activities=tuple(
                DebugActivity(
                    activity_id=row["activity_id"],
                    author_tag=row["author_tag"],
                    created_at=datetime.fromisoformat(row["created_at"]),
                    expires_at=datetime.fromisoformat(row["expires_at"]),
                    revoked_at=_datetime_or_none(row["revoked_at"]),
                    return_deadline=_datetime_or_none(row["return_deadline"]),
                    last_status=row["last_status"],
                    member_count=row["member_count"],
                    operation_count=row["operation_count"],
                )
                for row in activity_rows
            ),
            recent_operations=tuple(
                DebugOperation(
                    activity_id=row["activity_id"],
                    seq=row["seq"],
                    kind=row["kind"],
                    actor_tag=row["actor_tag"],
                    created_at=datetime.fromisoformat(row["created_at"]),
                    payload_keys=tuple(sorted(json.loads(row["payload"]).keys())),
                )
                for row in operation_rows
            ),
            active_sessions=active_sessions,
        )

    # --- scadenza ---------------------------------------------------------

    def purge_delivered(self, now: datetime, *, grace: timedelta = UNDELIVERED_TTL) -> int:
        """Chiude i canali che hanno finito il loro mestiere (D202).

        Due strade, e sono la stessa regola vista dalle due parti:

        - **ha raggiunto tutti**: ogni destinatario ha letto fino all'ultima
          riga **e l'uscita e' finita**, quindi non c'e' piu' niente da
          consegnare a nessuno, ne' adesso ne' dopo;
        - **non ce l'ha fatta in una settimana**: qualcuno non si e' mai
          collegato, e tenere il canale aperto per sempre in attesa di un
          telefono che magari e' in fondo a un crepaccio farebbe del server
          l'archivio che ADR 0002 gli vieta di essere.

        **"Consegnato" non vuol dire "finito", e confonderli chiude il canale
        di un'uscita ancora viva.** Una cordata che ha letto tutto quel che
        c'era alle otto del mattino ha letto *tutto quel che c'era alle otto
        del mattino*: alle nove parte l'avvio, a mezzogiorno il rientro, e
        quelle righe hanno bisogno dello stesso canale. Chiuderlo appena il
        conto torna significa rispondere **404** a chi e' in parete e
        spegnere il watchdog (D7) proprio sull'uscita che dovrebbe sorvegliare.
        Per questo la prima strada chiede **anche** che lo stato sia terminale:
        `returned` o `cancelled`, gli unici due dopo cui nessuno scrive piu'
        (§4.1). `overdue` **non** e' terminale — da li' si torna a `returned`,
        ed e' esattamente il momento in cui quel canale serve di piu'.

        Il tetto si conta **dall'ultima riga scritta** e non dalla condivisione:
        un piano corretto ieri e' qualcosa di nuovo da consegnare, e ripartire
        da capo e' quel che rende la settimana una finestra di consegna invece
        di una scadenza travestita. Vale **anche** per le uscite mai concluse:
        e' il tetto che raccoglie chi ha dimenticato di dichiarare il rientro,
        senza che l'assenza di un `returned` tenga aperto un canale per sempre.

        Non tocca chi non ha destinatari: per quello vale `purge_expired`, che
        resta il pavimento sotto tutto: trenta giorni e via, consegnato o no
        (ADR 0002, D104).
        """
        cutoff = (now - grace).isoformat()

        with self._write() as db:
            candidates = [
                row["activity_id"]
                for row in db.execute(
                    """
                    SELECT s.activity_id AS activity_id
                      FROM shared_activities AS s
                     WHERE EXISTS (
                            SELECT 1 FROM activity_members AS m
                             WHERE m.activity_id = s.activity_id AND m.left_at IS NULL
                     )
                    """
                ).fetchall()
            ]

            done: list[str] = []
            for activity_id in candidates:
                last = db.execute(
                    """
                    SELECT COALESCE(MAX(seq), 0) AS seq,
                           COALESCE(MAX(created_at), '') AS at
                      FROM operations WHERE activity_id = ?
                    """,
                    (activity_id,),
                ).fetchone()
                if last["seq"] == 0:
                    continue

                lowest = db.execute(
                    """
                    SELECT COALESCE(MIN(delivered_seq), 0) AS lowest
                      FROM activity_members
                     WHERE activity_id = ? AND left_at IS NULL
                    """,
                    (activity_id,),
                ).fetchone()["lowest"]

                # Solo un'uscita **finita** puo' dirsi consegnata: finche' e'
                # viva ha altre righe da scrivere, e chiudere il canale adesso
                # le lascerebbe senza strada. Il tetto sotto resta e vale
                # comunque, anche per chi non ha mai dichiarato il rientro.
                #
                # **E finita non basta** (D400): il voto si scrive dopo la fine
                # (D373), quindi al terminale si aggiunge una finestra di
                # `RATING_WINDOW` contata **dall'ultima riga**. Senza,
                # l'`activity_rated` di ogni compagno prendeva un 404 e la
                # media divergeva su ogni telefono.
                over = (
                    db.execute(
                        "SELECT last_status FROM shared_activities WHERE activity_id = ?",
                        (activity_id,),
                    ).fetchone()["last_status"]
                    in TERMINAL_STATUS
                ) and last["at"] <= (now - RATING_WINDOW).isoformat()

                if (over and lowest >= last["seq"]) or last["at"] <= cutoff:
                    done.append(activity_id)

            closed = sum(self._close_isolated(db, activity_id, now) for activity_id in done)

        return closed

    def purge_expired(self, now: datetime) -> int:
        """Cancella le condivisioni scadute con tutto quel che ci sta attaccato.

        Non e' pulizia: e' la meta' di ADR 0002 che si vede. Un canale che non
        dimentica e' un archivio, e questo prodotto ha promesso di non averne
        uno. Restituisce quante ne ha chiuse, cosi' che si possa dire — non
        dedurre — se sta funzionando.
        """
        with self._write() as db:
            expired = [
                row["activity_id"]
                for row in db.execute(
                    "SELECT activity_id FROM shared_activities WHERE expires_at <= ?",
                    (now.isoformat(),),
                ).fetchall()
            ]
            closed = sum(self._close_isolated(db, activity_id, now) for activity_id in expired)
            db.execute(
                "DELETE FROM channel_tombstones WHERE closed_at <= ?",
                ((now - TOMBSTONE_TTL).isoformat(),),
            )
        return closed

    @classmethod
    def _close_isolated(cls, db: sqlite3.Connection, activity_id: str, now: datetime) -> bool:
        """Chiude un canale in un savepoint suo: **il guasto di uno non e' di tutti** (D372).

        Nella transazione unica una riga che sollevava annullava le chiusure
        delle altre, e il giro dopo ripeteva lo stesso guasto per sempre.
        """
        db.execute("SAVEPOINT close_channel")
        try:
            cls._close_channel(db, activity_id, now)
        except Exception:  # noqa: BLE001 - logged, and the others go on (D372)
            _log.exception("chiusura del canale %s fallita", activity_id)
            db.execute("ROLLBACK TO SAVEPOINT close_channel")
            db.execute("RELEASE SAVEPOINT close_channel")
            return False
        db.execute("RELEASE SAVEPOINT close_channel")
        return True

    @staticmethod
    def _close_channel(db: sqlite3.Connection, activity_id: str, now: datetime) -> None:
        """Cancella un canale e ne lascia la lapide: di chi era, e basta (D533b).

        Prima i figli: puntano al padre, e con le foreign key accese cancellare
        il padre fallirebbe.
        """
        db.execute(
            "INSERT OR REPLACE INTO channel_tombstones (activity_id, author_id, closed_at) "
            "SELECT activity_id, author_id, ? FROM shared_activities WHERE activity_id = ?",
            (now.isoformat(), activity_id),
        )
        # **Le righe dell'affollamento perdono il nome** (R99, D615g): a canale
        # chiuso `publish_name` risponde 404, e un nome pubblicato non si
        # ritirava piu'. Il conteggio resta: un canale puo' chiudersi prima
        # del giorno dell'uscita, e la riga anonima si spazza su quello (D215).
        db.execute(
            f"UPDATE crowding_plans SET user_tag = NULL WHERE {_PLANS_OF}", _plans_of(activity_id)
        )
        db.execute("DELETE FROM operations WHERE activity_id = ?", (activity_id,))
        db.execute("DELETE FROM activity_members WHERE activity_id = ?", (activity_id,))
        db.execute("DELETE FROM shared_activities WHERE activity_id = ?", (activity_id,))

    def purge_expired_tokens(self, now: datetime) -> int:
        """Butta le sessioni e i magic link scaduti.

        Un gettone scaduto non apre niente — la scadenza si controlla a ogni
        richiesta — ma restare in tabella lo rende comunque un dato conservato
        senza motivo, e questo prodotto ne conserva il meno possibile.
        """
        with self._write() as db:
            sessions = db.execute(
                "DELETE FROM sessions WHERE expires_at <= ?", (now.isoformat(),)
            ).rowcount
            links = db.execute(
                "DELETE FROM magic_links WHERE expires_at <= ?", (now.isoformat(),)
            ).rowcount
            db.execute(
                "DELETE FROM resting_tags WHERE released_at <= ?",
                ((now - TAG_REST).isoformat(),),
            )
            # La permanente resta: la toglie solo la console (D702d, e).
            db.execute(
                "DELETE FROM login_lockouts WHERE locked_until IS NOT NULL AND locked_at <= ?",
                ((now - LOGIN_LOCK_FORGET).isoformat(),),
            )
            # Un'ora basta e avanza: la finestra che le conta e' di 15 minuti.
            db.execute(
                "DELETE FROM login_code_failures WHERE at <= ?",
                ((now - timedelta(hours=1)).isoformat(),),
            )
        return sessions + links

    # --- Community (D222, ADR 0005) ----------------------------------------

    def publish_community_profile(self, profile: CommunityProfile) -> None:
        """Mette (o rimette) il profilo di chi e' entrato in Community.

        Un `REPLACE`, non un `INSERT`: entrare due volte, o correggere la
        propria carta, e' la stessa riga riscritta — e chi rientra dopo essere
        uscito non deve trovare un errore al posto del proprio profilo.

        **Scrive quel che riceve e nient'altro.** L'elenco chiuso e' nello
        schema: un campo del profilo che qui non compare non sale, e per farlo
        salire serve toccare due punti apposta invece che uno per inerzia.
        """
        with self._write() as db:
            db.execute(
                """
                INSERT OR REPLACE INTO community_profiles (
                    user_id, gender, birth_year, city, bio,
                    wall_profiles, hold_types, rock_types, trad_capable,
                    equipment_level, rating, rating_count,
                    contact_channel, contact_value, joined_at, public_key, style,
                    medals
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    profile.user_id,
                    profile.gender,
                    profile.birth_year,
                    profile.city,
                    profile.bio,
                    profile.wall_profiles,
                    profile.hold_types,
                    profile.rock_types,
                    None if profile.trad_capable is None else int(profile.trad_capable),
                    json.dumps(profile.equipment_levels),
                    profile.rating,
                    profile.rating_count,
                    profile.contact_channel,
                    profile.contact_value,
                    profile.joined_at.isoformat(),
                    profile.public_key,
                    profile.style,
                    json.dumps(list(profile.medals)),
                ),
            )
            # **Si riscrivono tutte, non si aggiornano.** Chi cancella un grado
            # dal Profilo si aspetta che sparisca anche dalla propria carta, e
            # un `INSERT OR REPLACE` riga per riga lascerebbe in piedi le
            # discipline che questo giro non nomina piu'.
            db.execute("DELETE FROM community_skills WHERE user_id = ?", (profile.user_id,))
            for skill in profile.skills:
                db.execute(
                    """
                    INSERT INTO community_skills (
                        user_id, sport, comfort_grade, limit_grade, trad_grade,
                        km_comfort, ascent_comfort_metres, min_per_pitch_leader,
                        min_per_pitch_second, min_per_abseil, confidence, start_year
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        profile.user_id,
                        skill.sport,
                        skill.comfort_grade,
                        skill.limit_grade,
                        skill.trad_grade,
                        skill.km_comfort,
                        skill.ascent_comfort_metres,
                        skill.min_per_pitch_leader,
                        skill.min_per_pitch_second,
                        skill.min_per_abseil,
                        skill.confidence,
                        skill.start_year,
                    ),
                )

    def publish_community_photos(self, user_id: str, photos: tuple[CommunityPhoto, ...]) -> None:
        """Mette (o rimette) le foto di uno.

        **Si riscrivono tutte**, come le capacita' (D300): chi toglie una foto
        dal profilo si aspetta che sparisca anche di qui, e un aggiornamento
        riga per riga lascerebbe in piedi quel che questo giro non nomina piu'.
        """
        with self._write() as db:
            db.execute("DELETE FROM community_photos WHERE user_id = ?", (user_id,))
            for photo in photos:
                db.execute(
                    """
                    INSERT INTO community_photos (
                        user_id, position, blob, nonce, mac, key_id
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        photo.position,
                        photo.blob,
                        photo.nonce,
                        photo.mac,
                        photo.key_id,
                    ),
                )
            # Le chiavi cifrate di una foto che non c'e' piu' non aprono niente:
            # si tolgono invece di restare mute fino alla scadenza.
            db.execute(
                """
                DELETE FROM community_photo_keys
                 WHERE owner_id = ?
                   AND NOT EXISTS (
                        SELECT 1 FROM community_photos AS p
                         WHERE p.user_id = community_photo_keys.owner_id
                           AND p.position = community_photo_keys.position
                           AND p.key_id = community_photo_keys.key_id
                   )
                """,
                (user_id,),
            )

    def public_photo(self, user_id: str) -> CommunityPhoto | None:
        """**Solo la pubblica**, per chi sfoglia (ADR 0007).

        La query **nomina `position = 1`** invece di leggere tutto e filtrare
        dopo: e' la stessa mossa con cui il contatto non esce dalle ricerche
        (D42, `_to_community_card`) — quel che non deve uscire **non viene
        letto**, invece di essere letto e poi scartato da chi compone la
        risposta. Un filtro dimenticato a valle e' un difetto; una query che
        non puo' nemmeno vedere le altre righe, no.

        **Per la stessa ragione la foto tolta da un Moderator non esce di qui**
        (D407): la rimozione sta nella `WHERE`, non in un `if` di chi compone la
        carta. La foto **resta nella sua tabella** — la rimozione e' temporanea,
        e il device la rimanderebbe comunque a ogni sincronizzazione — ma da qui
        non passa, e questo e' l'unico punto da cui una foto pubblica esce.
        """
        with self._read() as db:
            row = db.execute(
                """
                SELECT position, blob, nonce, mac, key_id
                  FROM community_photos
                 WHERE user_id = ? AND position = ?
                   AND user_id NOT IN (
                        SELECT user_id FROM community_takedowns WHERE what = 'photo'
                   )
                """,
                (user_id, PUBLIC_PHOTO_POSITION),
            ).fetchone()
        # **Le colonne si nominano**: scrivere `SELECT *` qui vorrebbe dire che
        # il giorno che qualcuno cambia la query esce quel che non deve. Stessa
        # mossa di `_to_community_card` col recapito (D42).
        return None if row is None else _to_photo(row)

    def photos_for_match(self, user_id: str) -> tuple[CommunityPhoto, ...]:
        """**Tutte**, per la consegna di un match (D246, ADR 0007).

        Esce da qui e **da nessun'altra lettura**: chi chiama deve aver gia'
        verificato il match, come per il contatto (`contact_for_match`, R16).
        """
        with self._read() as db:
            rows = db.execute(
                "SELECT * FROM community_photos WHERE user_id = ? ORDER BY position",
                (user_id,),
            ).fetchall()
        # La chiave non esce da qui: sta cifrata per chi legge in
        # `community_photo_keys`, e la porta `photo_keys_for` (D633).
        return tuple(_to_photo(row) for row in rows)

    # -- Le chiavi delle riservate, cifrate per chi le riceve (D633) ---------

    def put_photo_keys(
        self,
        *,
        owner_id: str,
        reader_id: str,
        owner_pub: str,
        reader_pub: str,
        keys: tuple[WrappedPhotoKey, ...],
        now: datetime,
    ) -> int:
        """Posa le chiavi di `owner_id` cifrate per `reader_id`. Torna quante.

        **Entra solo quel che si potra' aprire**: le due pubbliche devono essere
        quelle di oggi e ogni chiave deve nominare la foto che c'e' adesso. Fra
        due persone bloccate non entra niente. **Chi chiama non lo sa** (D80,
        D46): il numero serve ai test, non esce dall'API.
        """
        if owner_id == reader_id or not keys:
            return 0
        with self._write() as db:
            if _blocked_in(db, owner_id, reader_id):
                return 0
            pubs = {
                row["user_id"]: row["public_key"]
                for row in db.execute(
                    "SELECT user_id, public_key FROM community_profiles WHERE user_id IN (?, ?)",
                    (owner_id, reader_id),
                )
            }
            if pubs.get(owner_id) != owner_pub or pubs.get(reader_id) != reader_pub:
                return 0
            current = {
                row["position"]: row["key_id"]
                for row in db.execute(
                    "SELECT position, key_id FROM community_photos"
                    " WHERE user_id = ? AND key_id IS NOT NULL",
                    (owner_id,),
                )
            }
            put = 0
            for key in keys:
                if current.get(key.position) != key.key_id:
                    continue
                db.execute(
                    """
                    INSERT OR REPLACE INTO community_photo_keys (
                        owner_id, reader_id, position, key_id, wrapped, nonce, mac,
                        owner_pub, reader_pub, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        owner_id,
                        reader_id,
                        key.position,
                        key.key_id,
                        key.wrapped,
                        key.nonce,
                        key.mac,
                        owner_pub,
                        reader_pub,
                        now.isoformat(),
                    ),
                )
                put += 1
        return put

    def photo_keys_for(self, *, owner_id: str, reader_id: str) -> dict[int, WrappedPhotoKey]:
        """Le chiavi di `owner_id` per `reader_id` **che si possono ancora aprire**.

        Una riga con una foto, una pubblica di chi possiede o una di chi legge
        diverse da quelle di oggi non esce: non aprirebbe niente, o aprirebbe la
        foto di prima.
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT k.position, k.key_id, k.wrapped, k.nonce, k.mac
                  FROM community_photo_keys AS k
                  JOIN community_photos AS p
                    ON p.user_id = k.owner_id AND p.position = k.position
                   AND p.key_id = k.key_id
                  JOIN community_profiles AS mine ON mine.user_id = k.owner_id
                  JOIN community_profiles AS theirs ON theirs.user_id = k.reader_id
                 WHERE k.owner_id = ? AND k.reader_id = ?
                   AND mine.public_key = k.owner_pub
                   AND theirs.public_key = k.reader_pub
                """,
                (owner_id, reader_id),
            ).fetchall()
        return {
            row["position"]: WrappedPhotoKey(
                position=row["position"],
                key_id=row["key_id"],
                wrapped=row["wrapped"],
                nonce=row["nonce"],
                mac=row["mac"],
            )
            for row in rows
        }

    def purge_photo_keys(self, now: datetime, *, ttl: timedelta = LIKE_TTL) -> int:
        """Butta le chiavi che nessuno e' passato a prendere: scadono coi like."""
        with self._write() as db:
            return db.execute(
                "DELETE FROM community_photo_keys WHERE created_at < ?",
                ((now - ttl).isoformat(),),
            ).rowcount

    def _skills_of(self, db: sqlite3.Connection, user_id: str) -> tuple[CommunitySkill, ...]:
        """Le capacita' di uno, nell'ordine in cui sono state scritte.

        Prende la connessione invece di aprirne una: chi legge una carta sta
        gia' dentro una lettura, e aprirne una seconda per ogni riga sarebbe
        una query per carta sfogliata.
        """
        return tuple(
            _to_skill(row)
            for row in db.execute(
                "SELECT * FROM community_skills WHERE user_id = ? ORDER BY rowid",
                (user_id,),
            ).fetchall()
        )

    def community_profile(self, user_id: str) -> CommunityProfile | None:
        """Il profilo di uno, **contatto compreso**: uso interno.

        Non e' quel che esce da una ricerca — per quello c'e' `community_cards`,
        che il contatto non lo porta (ADR 0005 §3). Tenere due letture separate
        e' voluto: se ce ne fosse una sola, il contatto uscirebbe il giorno che
        qualcuno riusa questa per rispondere a una richiesta.
        """
        with self._read() as db:
            row = db.execute(
                "SELECT * FROM community_profiles WHERE user_id = ?", (user_id,)
            ).fetchone()
            if row is None:
                return None
            skills = self._skills_of(db, user_id)
        return replace(_to_community_profile(row), skills=skills)

    def likes_since(self, liker_id: str, since: datetime) -> int:
        """Quanti like nuovi ha messo costui da `since` (D41, D752)."""
        with self._read() as db:
            row = db.execute(
                "SELECT COUNT(*) AS quanti FROM community_like_log "
                "WHERE user_id = ? AND liked_at >= ?",
                (liker_id, since.isoformat()),
            ).fetchone()
            return int(row["quanti"])

    def take_like_slot(
        self,
        *,
        liker_id: str,
        now: datetime,
        daily_limit: int,
        plan_limit: int | None = None,
    ) -> LikeSlot:
        """Prende un posto del tetto dei like del giorno (D752, D811).

        **Ogni like conta, chiunque sia il bersaglio e anche se rifatto**
        (Codex c14-M5): iscritto, bloccante, tag che non c'e', like gia' messo.
        Un conto che guardasse il bersaglio direbbe chi ti ha bloccato (D46) e
        chi e' iscritto (D80). `False` = tetto raggiunto, niente scritto.
        Conto e scrittura nella stessa transazione: due like in parallelo non
        passano entrambi sull'ultimo posto. [plan_limit]: il tetto del Base
        (D745d), `None` col Pro o coi limiti spenti.
        """
        with self._write() as db:
            db.execute(
                "DELETE FROM community_like_log WHERE liked_at < ?",
                ((now - timedelta(days=1)).isoformat(),),
            )
            today = db.execute(
                "SELECT COUNT(*) AS quanti FROM community_like_log WHERE user_id = ?",
                (liker_id,),
            ).fetchone()
            used = int(today["quanti"])
            if used >= daily_limit:
                return LikeSlot.QUOTA
            # Il tetto del Base (D745d) e' un altro rifiuto: lo si dice col
            # foglio Pro, non come il tetto di tutti.
            if plan_limit is not None and used >= plan_limit:
                return LikeSlot.PLAN
            db.execute(
                "INSERT INTO community_like_log (user_id, liked_at) VALUES (?, ?)",
                (liker_id, now.isoformat()),
            )
            return LikeSlot.TAKEN

    def like(
        self,
        *,
        liker_id: str,
        liked_id: str,
        now: datetime,
    ) -> bool:
        """Mette like (D40). Il tetto lo prende chi chiama, prima (`take_like_slot`). Torna `True` se **da questo like nasce un match**.

        Rifarlo non fa danno: la riga che c'e' **resta com'e'** (Codex ciclo 10,
        L3-3: riscritta, azzerava `offered_at`/`delivered_at` e spostava
        `liked_at`), e torna `True` se il match c'e'.

        **Un like verso chi ti ha bloccato non attacca**, e chi lo mette non lo
        scopre: la risposta e' la stessa di un like caduto nel vuoto. Dirlo
        renderebbe il blocco osservabile da fuori, cioe' lo trasformerebbe in
        un'informazione su chi ha bloccato (D46).
        """
        if liker_id == liked_id:
            return False

        with self._write() as db:
            if _blocked_in(db, liker_id, liked_id):
                return False
            db.execute(
                """
                INSERT INTO community_likes (liker_id, liked_id, liked_at)
                VALUES (?, ?, ?)
                ON CONFLICT (liker_id, liked_id) DO NOTHING
                """,
                (liker_id, liked_id, now.isoformat()),
            )
        return self.matched(liker_id, liked_id)

    def unlike(self, *, liker_id: str, liked_id: str) -> None:
        """Toglie il like, e **con lui il match** se c'era.

        Il match e' la condizione «esistono tutt'e due i like»: tolto uno, non
        c'e' piu' — e il contatto smette di essere leggibile **dai due**, non
        solo da chi ha ritirato. Un contatto che sopravvive al ripensamento
        sarebbe un consenso che non si puo' revocare.
        """
        with self._write() as db:
            db.execute(
                "DELETE FROM community_likes WHERE liker_id = ? AND liked_id = ?",
                (liker_id, liked_id),
            )
            # Le chiavi cifrate col like se ne vanno col like (D633).
            db.execute(
                "DELETE FROM community_photo_keys WHERE owner_id = ? AND reader_id = ?",
                (liker_id, liked_id),
            )
            # **Il match sciolto azzera la consegna dell'altro** (Codex c11
            # L3-1): un `offered_at` di prima farebbe scadere subito, nella
            # scopa, il match che nascesse da un like rimesso, e l'altro non
            # riceverebbe mai il contatto.
            db.execute(
                "UPDATE community_likes SET offered_at = NULL, delivered_at = NULL"
                " WHERE liker_id = ? AND liked_id = ?",
                (liked_id, liker_id),
            )

    def matched(self, one: str, other: str) -> bool:
        """C'e' un match fra due persone? **Derivato, mai memorizzato.**

        Due like che si incontrano, e il blocco lo scioglie: chi blocca dopo un
        match non deve restare raggiungibile: sarebbe la meta' del blocco.

        **Anche la sospensione lo tiene chiuso** (D397d, R90): recapito e foto
        di chi e' sospeso non escono, nemmeno da un like messo prima. Si filtra
        e non si cancella: tolta la sospensione, il match torna.
        """
        if one == other or self._blocked_between(one, other):
            return False
        with self._read() as db:
            row = db.execute(
                """
                SELECT COUNT(*) AS n FROM community_likes
                 WHERE ((liker_id = ? AND liked_id = ?)
                    OR (liker_id = ? AND liked_id = ?))
                   AND liker_id NOT IN (SELECT user_id FROM community_suspensions)
                   AND liked_id NOT IN (SELECT user_id FROM community_suspensions)
                """,
                (one, other, other, one),
            ).fetchone()
        return row["n"] == 2

    def matches_of(self, user_id: str) -> list[str]:
        """Con chi uno ha un match, per `user_id` (D40: si salvano)."""
        with self._read() as db:
            rows = db.execute(
                """
                SELECT mine.liked_id AS other
                  FROM community_likes AS mine
                  JOIN community_likes AS theirs
                    ON theirs.liker_id = mine.liked_id
                   AND theirs.liked_id = mine.liker_id
                 WHERE mine.liker_id = ?
                   AND mine.liked_id NOT IN (
                        SELECT blocked_id FROM community_blocks WHERE blocker_id = ?
                        UNION
                        SELECT blocker_id FROM community_blocks WHERE blocked_id = ?
                   )
                   AND mine.liked_id NOT IN (SELECT user_id FROM community_suspensions)
                 ORDER BY mine.liked_at
                """,
                (user_id, user_id, user_id),
            ).fetchall()
        return [row["other"] for row in rows]

    def deliver_matches(self, user_id: str, others: list[str], now: datetime) -> int:
        """Segna che `user_id` ha ricevuto i tag di `others`, e **cancella quel
        che e' arrivato a tutt'e due** (D246).

        E' la ricevuta di consegna dei match, e come `mark_delivered` (D202) e'
        una cosa che il server **osserva**, non che l'app dichiara: chi chiede
        l'elenco dei match ha ricevuto quei tag, e non serve un ack a parte.

        **Non torna indietro**: `COALESCE` e non un assegnamento, o un telefono
        che rilegge dopo un reinstallo riaprirebbe una consegna gia' avvenuta.

        La cancellazione e' **il punto della decisione**: quando tutt'e due i
        like sono segnati, il server non ha piu' bisogno di quella coppia — la
        relazione vive negli Album sui due telefoni — e tenerla sarebbe il
        registro di chi si e' accoppiato con chi che ADR 0002 non vuole.
        Torna quante coppie se ne sono andate.
        """
        if not others:
            return 0

        marks = ",".join("?" * len(others))
        with self._write() as db:
            db.execute(
                f"""
                UPDATE community_likes
                   SET delivered_at = COALESCE(delivered_at, ?)
                 WHERE liker_id = ? AND liked_id IN ({marks})
                   AND offered_at IS NOT NULL
                   -- **Solo un match** (Codex ciclo 10, c10-M1-1): un like
                   -- rimasto solo fra il GET e la conferma non e' consegnato.
                   AND EXISTS (
                        SELECT 1 FROM community_likes AS theirs
                         WHERE theirs.liker_id = community_likes.liked_id
                           AND theirs.liked_id = community_likes.liker_id
                   )
                """,
                (now.isoformat(), user_id, *others),
            )
            # Via la coppia, non la singola riga: cancellarne una sola
            # scioglierebbe il match per l'altro, che e' quel che fa `unlike` —
            # una cosa diversa, e voluta da chi la chiede.
            done = db.execute(
                f"""
                DELETE FROM community_likes
                 WHERE liker_id = ? AND liked_id IN ({marks})
                   AND delivered_at IS NOT NULL
                   AND EXISTS (
                        SELECT 1 FROM community_likes AS theirs
                         WHERE theirs.liker_id = community_likes.liked_id
                           AND theirs.liked_id = community_likes.liker_id
                           AND theirs.delivered_at IS NOT NULL
                   )
                """,
                (user_id, *others),
            ).rowcount
            # E la meta' rimasta: la `DELETE` di sopra ne toglie una per volta,
            # e lasciare l'altra sola vorrebbe dire un like non ricambiato che
            # rimetterebbe quella carta nello sfoglio.
            db.execute(
                f"""
                DELETE FROM community_likes
                 WHERE liked_id = ? AND liker_id IN ({marks})
                   AND delivered_at IS NOT NULL
                   AND NOT EXISTS (
                        SELECT 1 FROM community_likes AS mine
                         WHERE mine.liker_id = ?
                           AND mine.liked_id = community_likes.liker_id
                   )
                """,
                (user_id, *others, user_id),
            )
            # **Le chiavi cifrate se ne vanno con la coppia** (D633), non alla
            # prima consegna: finche' un like resta, il match si riconsegna, e
            # una consegna senza chiave toglierebbe dall'Album la copia aperta.
            db.execute(
                f"""
                DELETE FROM community_photo_keys
                 WHERE ((owner_id = ? AND reader_id IN ({marks}))
                     OR (reader_id = ? AND owner_id IN ({marks})))
                   AND NOT EXISTS (
                        SELECT 1 FROM community_likes AS l
                         WHERE (l.liker_id = community_photo_keys.owner_id
                                AND l.liked_id = community_photo_keys.reader_id)
                            OR (l.liker_id = community_photo_keys.reader_id
                                AND l.liked_id = community_photo_keys.owner_id)
                   )
                """,
                (user_id, *others, user_id, *others),
            )
        return done

    def purge_undelivered_likes(self, now: datetime, *, ttl: timedelta = LIKE_TTL) -> int:
        """Butta i like che **nessuno e' passato a prendere** entro [LIKE_TTL].

        Senza questa, un like non consegnato resterebbe sul server per sempre —
        e i profili Community devono restare **l'unica cosa senza scadenza**
        (R26). Un like e' un canale aperto verso qualcuno, e qui i canali
        scadono tutti (ADR 0002).

        Il prezzo, e va detto: **chi non apre l'app per trenta giorni perde un
        match**, e non c'e' modo di dirglielo — al suo telefono quel match non
        e' mai esistito. E' meno grave del registro permanente che si evita, ma
        e' una perdita vera, non un dettaglio di manutenzione.
        """
        limit = (now - ttl).isoformat()
        with self._write() as db:
            # **Una mezza coppia gia' consegnata non resta** (Codex ciclo 10,
            # c10-M1-1): aspettava l'altro, e l'altro non c'e' piu'. Prima delle
            # scadenze qui sotto, cosi' chi e' passato ha un giro di margine.
            orphans = db.execute(
                """
                DELETE FROM community_likes
                 WHERE delivered_at IS NOT NULL
                   AND NOT EXISTS (
                        SELECT 1 FROM community_likes AS theirs
                         WHERE theirs.liker_id = community_likes.liked_id
                           AND theirs.liked_id = community_likes.liker_id
                   )
                """
            ).rowcount
            # **Dal match, non dal primo like** (c10-M3-3): un like del giorno 0
            # ricambiato al 29,9 se ne andava al 30, e il match con lui. Un
            # match **offerto** lo chiude `purge_unconfirmed_deliveries`; un
            # like offerto rimasto solo (l'altro l'ha tolto) scade come gli altri.
            expired = db.execute(
                """
                DELETE FROM community_likes
                 WHERE delivered_at IS NULL
                   AND MAX(liked_at, COALESCE((
                        SELECT theirs.liked_at FROM community_likes AS theirs
                         WHERE theirs.liker_id = community_likes.liked_id
                           AND theirs.liked_id = community_likes.liker_id
                   ), liked_at)) < ?
                   AND (offered_at IS NULL OR NOT EXISTS (
                        SELECT 1 FROM community_likes AS theirs
                         WHERE theirs.liker_id = community_likes.liked_id
                           AND theirs.liked_id = community_likes.liker_id
                   ))
                """,
                (limit,),
            ).rowcount
            return orphans + expired

    # -- La conferma delle consegne (D693) ------------------------------------

    def offer_matches(self, user_id: str, others: list[str], now: datetime) -> None:
        """Segna la **prima** volta che i match verso `others` escono a `user_id`.

        `COALESCE`: rileggere non sposta la scadenza, o un telefono che non
        conferma mai terrebbe la coppia per sempre.
        """
        if not others:
            return
        marks = ",".join("?" * len(others))
        with self._write() as db:
            db.execute(
                f"""
                UPDATE community_likes
                   SET offered_at = COALESCE(offered_at, ?)
                 WHERE liker_id = ? AND liked_id IN ({marks})
                """,
                (now.isoformat(), user_id, *others),
            )

    def offer_rematch_requests(self, recipient_id: str, senders: list[str], now: datetime) -> None:
        """La prima consegna delle richieste di `senders` a `recipient_id`."""
        self._offer("community_rematch_requests", recipient_id, senders, now)

    def _offer(self, table: str, recipient_id: str, senders: list[str], now: datetime) -> None:
        if not senders:
            return
        marks = ",".join("?" * len(senders))
        with self._write() as db:
            db.execute(
                f"""
                UPDATE {table}
                   SET offered_at = COALESCE(offered_at, ?)
                 WHERE recipient_id = ? AND sender_id IN ({marks})
                """,
                (now.isoformat(), recipient_id, *senders),
            )

    def confirm_card_refreshes(self, recipient_id: str, senders: list[str]) -> list[str]:
        """Il telefono ha scritto le carte di `senders`: via gli avvisi **e le
        chiavi foto** che portavano (D633). Torna i mittenti davvero tolti."""
        with self._write() as db:
            gone = _confirm_in(db, "community_card_refreshes", recipient_id, senders)
            for sender_id in gone:
                _drop_refresh_keys(db, owner_id=sender_id, reader_id=recipient_id)
        return gone

    def confirm_rematch_requests(self, recipient_id: str, senders: list[str]) -> list[str]:
        """Il telefono ha tenuto le richieste di `senders`: via dal server."""
        return self._confirm("community_rematch_requests", recipient_id, senders)

    def _confirm(self, table: str, recipient_id: str, senders: list[str]) -> list[str]:
        with self._write() as db:
            return _confirm_in(db, table, recipient_id, senders)

    def purge_unconfirmed_deliveries(
        self, now: datetime, *, window: timedelta = CONFIRM_WINDOW
    ) -> int:
        """Chiude le consegne che nessuno ha confermato entro [CONFIRM_WINDOW]
        dalla prima uscita (D693): il match vale consegnato, avvisi e richieste
        se ne vanno con le loro chiavi foto.

        **Dalla prima uscita, non dalla posa**: dalla posa un avviso vecchio
        scadrebbe prima ancora di essere offerto.
        """
        limit = (now - window).isoformat()
        with self._read() as db:
            pending = db.execute(
                "SELECT liker_id, liked_id FROM community_likes"
                " WHERE offered_at < ? AND delivered_at IS NULL",
                (limit,),
            ).fetchall()
        by_liker: dict[str, list[str]] = {}
        for row in pending:
            by_liker.setdefault(row["liker_id"], []).append(row["liked_id"])
        gone = 0
        for liker_id, liked in by_liker.items():
            gone += self.deliver_matches(liker_id, liked, now)

        with self._write() as db:
            refreshes = db.execute(
                "SELECT sender_id, recipient_id FROM community_card_refreshes WHERE offered_at < ?",
                (limit,),
            ).fetchall()
            db.execute("DELETE FROM community_card_refreshes WHERE offered_at < ?", (limit,))
            gone += len(refreshes)
            gone += db.execute(
                "DELETE FROM community_rematch_requests WHERE offered_at < ?", (limit,)
            ).rowcount
            for row in refreshes:
                _drop_refresh_keys(db, owner_id=row["sender_id"], reader_id=row["recipient_id"])
        return gone

    # -- La carta che cambia (D578) -----------------------------------------

    def post_card_refreshes(self, sender_id: str, recipient_ids: list[str], now: datetime) -> None:
        """Segna che `sender_id` ha una carta nuova per ciascun destinatario.

        Una riga per coppia: rifarlo e' la stessa riga (`INSERT OR REPLACE` ne
        rinnova solo l'istante). Chi ti ha bloccato, o tu lui, non riceve
        niente — e non lo si dice (D46).
        """
        with self._write() as db:
            for recipient_id in recipient_ids:
                if recipient_id == sender_id:
                    continue
                blocked = db.execute(
                    """
                    SELECT COUNT(*) AS n FROM community_blocks
                     WHERE (blocker_id = ? AND blocked_id = ?)
                        OR (blocker_id = ? AND blocked_id = ?)
                    """,
                    (sender_id, recipient_id, recipient_id, sender_id),
                ).fetchone()["n"]
                if blocked:
                    continue
                db.execute(
                    """
                    INSERT OR REPLACE INTO community_card_refreshes
                        (sender_id, recipient_id, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (sender_id, recipient_id, now.isoformat()),
                )

    def card_refreshes_for(
        self, recipient_id: str, *, offer_at: datetime | None = None
    ) -> list[CommunityProfile]:
        """I profili di chi ha una carta nuova per `recipient_id`, **senza
        contatti**, con le stesse esclusioni dello sfoglio (D46, D397).

        Il blocco e la sospensione si rileggono **qui**, non alla posa: un
        blocco arrivato nel frattempo deve valere.

        `offer_at`: segna anche la prima consegna (D693) **nella stessa
        transazione** (Codex ciclo 10, L3-1): offerti dopo, un avviso
        ripubblicato in mezzo risultava uscito e la conferma lo toglieva.
        """
        with self._write() if offer_at is not None else self._read() as db:
            rows = db.execute(
                """
                SELECT p.* FROM community_profiles AS p
                  JOIN community_card_refreshes AS r ON r.sender_id = p.user_id
                 WHERE r.recipient_id = ?
                   AND p.user_id NOT IN (
                        SELECT blocked_id FROM community_blocks WHERE blocker_id = ?
                        UNION
                        SELECT blocker_id FROM community_blocks WHERE blocked_id = ?
                   )
                   AND p.user_id NOT IN (SELECT user_id FROM community_suspensions)
                 ORDER BY r.created_at
                """,
                (recipient_id, recipient_id, recipient_id),
            ).fetchall()
            senders = [row["user_id"] for row in rows]
            by_user = self._skills_by_user(db, senders)
            if offer_at is not None and senders:
                marks = ",".join("?" * len(senders))
                db.execute(
                    f"""
                    UPDATE community_card_refreshes
                       SET offered_at = COALESCE(offered_at, ?)
                     WHERE recipient_id = ? AND sender_id IN ({marks})
                    """,
                    (offer_at.isoformat(), recipient_id, *senders),
                )
        return [
            replace(_to_community_card(row), skills=by_user.get(row["user_id"], ())) for row in rows
        ]

    def clear_card_refreshes(self, recipient_id: str) -> int:
        """Cancella **tutti** gli avvisi per `recipient_id`: chiedere e'
        ricevere (come i match, D246). Anche quelli filtrati: un avviso che non
        si puo' consegnare non deve restare."""
        with self._write() as db:
            return db.execute(
                "DELETE FROM community_card_refreshes WHERE recipient_id = ?",
                (recipient_id,),
            ).rowcount

    def purge_card_refreshes(self, now: datetime, *, ttl: timedelta = CARD_REFRESH_TTL) -> int:
        """Butta gli avvisi che nessuno ha ritirato entro [CARD_REFRESH_TTL].

        Comprende le richieste di rimatch (D583): stessa scadenza, stessa natura.
        """
        limit = (now - ttl).isoformat()
        with self._write() as db:
            gone = db.execute(
                "DELETE FROM community_card_refreshes WHERE created_at < ?", (limit,)
            ).rowcount
            gone += db.execute(
                "DELETE FROM community_rematch_requests WHERE created_at < ?", (limit,)
            ).rowcount
        return gone

    # -- «Mi interessi di nuovo» (D583) --------------------------------------

    def post_rematch_request(self, sender_id: str, recipient_id: str, now: datetime) -> None:
        """Segna che `sender_id` ha rimesso «Mi interessa» a chi aveva gia' nell'Album.

        Una riga per coppia. Chi ti ha bloccato, o tu lui, non riceve niente — e
        non lo si dice (D46).
        """
        if recipient_id == sender_id:
            return
        with self._write() as db:
            if _blocked_in(db, sender_id, recipient_id):
                return
            db.execute(
                """
                INSERT OR REPLACE INTO community_rematch_requests
                    (sender_id, recipient_id, created_at)
                VALUES (?, ?, ?)
                """,
                (sender_id, recipient_id, now.isoformat()),
            )

    def rematch_requests_for(self, recipient_id: str) -> list[str]:
        """Gli `user_id` di chi chiede di rifare match con `recipient_id`.

        Blocco e sospensione si rileggono **qui**, non alla posa (D46, D397).
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT r.sender_id AS sender FROM community_rematch_requests AS r
                  JOIN community_profiles AS p ON p.user_id = r.sender_id
                 WHERE r.recipient_id = ?
                   AND r.sender_id NOT IN (
                        SELECT blocked_id FROM community_blocks WHERE blocker_id = ?
                        UNION
                        SELECT blocker_id FROM community_blocks WHERE blocked_id = ?
                   )
                   AND r.sender_id NOT IN (SELECT user_id FROM community_suspensions)
                 ORDER BY r.created_at
                """,
                (recipient_id, recipient_id, recipient_id),
            ).fetchall()
        return [row["sender"] for row in rows]

    def clear_rematch_requests(self, recipient_id: str) -> int:
        """Cancella **tutte** le richieste per `recipient_id`: chiedere e' ricevere."""
        with self._write() as db:
            return db.execute(
                "DELETE FROM community_rematch_requests WHERE recipient_id = ?",
                (recipient_id,),
            ).rowcount

    # -- La busta della sessione web (D270, ADR 0002) ---------------------
    #
    # Tre metodi e nient'altro: si posa, si ritira, si butta. **Non c'e' un
    # metodo che guardi dentro**, e non e' una dimenticanza — il server non ha
    # la chiave, quindi non potrebbe nemmeno volendo, e un metodo che ci provi
    # sarebbe il primo passo per dargliela.

    def put_web_snapshot(
        self,
        *,
        user_id: str,
        blob: bytes,
        nonce: bytes,
        mac: bytes,
        pairing_id: str,
        device_pub: str,
        device_mac: str,
        now: datetime,
        ttl: timedelta = WEB_SNAPSHOT_TTL,
    ) -> datetime:
        """Posa la busta di `user_id`, e restituisce quando scade.

        **Sostituisce quella di prima** invece di affiancarla: due buste vive
        vorrebbero dire che chiudere una sessione ne lascia un'altra leggibile,
        e nessuno saprebbe quale delle due. Aprire una sessione web nuova
        chiude la precedente, ed e' quel che ci si aspetta.
        """
        expires_at = now + ttl
        with self._write() as db:
            db.execute(
                """
                INSERT INTO web_snapshots
                    (user_id, blob, nonce, mac, pairing_id, device_pub, device_mac,
                     created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    blob = excluded.blob,
                    nonce = excluded.nonce,
                    mac = excluded.mac,
                    pairing_id = excluded.pairing_id,
                    device_pub = excluded.device_pub,
                    device_mac = excluded.device_mac,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at,
                    browser_token = NULL,
                    baton = NULL,
                    baton_at = NULL,
                    edits_blob = NULL,
                    edits_nonce = NULL,
                    edits_mac = NULL
                """,
                (
                    user_id,
                    blob,
                    nonce,
                    mac,
                    pairing_id,
                    device_pub,
                    device_mac,
                    now.isoformat(),
                    expires_at.isoformat(),
                ),
            )
        return expires_at

    def web_snapshot(self, *, user_id: str, now: datetime) -> dict[str, object] | None:
        """La busta di `user_id`, o `None` se non c'e' **o e' scaduta**.

        **La scadenza si controlla qui, non solo nella scopa** (T5): la scopa
        gira ogni quarto d'ora e su un server poco visitato anche meno, quindi
        fidarsi solo di lei vorrebbe dire servire buste oltre l'ora promessa.
        Una riga scaduta che c'e' ancora **non esiste** per chi legge.
        """
        with self._read() as db:
            row = db.execute(
                """
                SELECT blob, nonce, mac, expires_at FROM web_snapshots
                 WHERE user_id = ? AND expires_at > ?
                """,
                (user_id, now.isoformat()),
            ).fetchone()
        if row is None:
            return None
        return {
            "blob": row["blob"],
            "nonce": row["nonce"],
            "mac": row["mac"],
            "expires_at": row["expires_at"],
        }

    def claim_web_snapshot(
        self, *, pairing_id: str, now: datetime, browser_token: str | None = None
    ) -> dict[str, object] | None:
        """La busta di questo appaiamento, **e poi non piu'** (D315b).

        **Un solo ritiro riuscito.** Il `pairing_id` sta nel QR, quindi si deve
        assumere che chiunque abbia visto lo schermo ce l'abbia: la difesa e' la
        chiave privata del browser, che non esce dal tab, non l'id. Ma un id che
        continua a servire byte e' un id che vale la pena di rubare, e
        consegnare una volta sola riduce la finestra a quella richiesta.

        ⚠️ **Una pagina ricaricata non ritira di nuovo, ed e' voluto**: la
        privata e' persa col tab, quindi la busta sarebbe comunque illeggibile.
        Riconsegnarla darebbe byte a chi non li puo' aprire.

        **Non si passa da `user_id`**: il browser non sa di chi sia la busta e
        non deve saperlo — se dicesse al server un identificatore, chiunque ne
        indovinasse uno chiederebbe la busta di un altro.

        La scadenza si controlla qui e non solo nella scopa (T5), che gira ogni
        quarto d'ora: una riga scaduta che c'e' ancora **non esiste**.
        """
        with self._write() as db:
            row = db.execute(
                """
                SELECT blob, nonce, mac, device_pub, device_mac, expires_at FROM web_snapshots
                 WHERE pairing_id = ? AND expires_at > ?
                """,
                (pairing_id, now.isoformat()),
            ).fetchone()
            if row is None:
                return None
            # **Si spegne il ritiro, non si butta la busta**: la sessione web
            # vive l'ora di D28 e il device puo' ancora stracciarla col logout.
            # Quel che finisce e' la possibilita' di ritirarla una seconda volta.
            # **Il gettone nasce qui, nella stessa scrittura** (D743): chi ritira
            # e' l'unico a riceverlo, e un secondo ritiro non c'e'.
            db.execute(
                "UPDATE web_snapshots SET pairing_id = NULL, browser_token = ? WHERE pairing_id = ?",
                (browser_token, pairing_id),
            )
        return {
            "blob": row["blob"],
            "nonce": row["nonce"],
            "mac": row["mac"],
            "device_pub": row["device_pub"],
            "device_mac": row["device_mac"],
            "expires_at": row["expires_at"],
        }

    # -- L'appaiamento in attesa (D315) ------------------------------------

    def open_web_pairing(
        self,
        *,
        pairing_id: str,
        browser_pub: str,
        browser_mac: str,
        now: datetime,
        ttl: timedelta = WEB_PAIRING_TTL,
        cap: int = WEB_PAIRINGS_OPEN_MAX,
    ) -> datetime:
        """Il browser chiede un appaiamento, e restituisce quando scade.

        **Non serve essere autenticati per arrivare qui**, e non e' una svista:
        chi apre il browser non ha credenziali (D24) — l'identita' la porta il
        telefono quando inquadra. Quel che si crea e' una riga senza utente e
        senza potere: contiene una chiave **pubblica** e un id, e finche' un
        telefono autenticato non la compie non apre e non tocca niente.

        Oltre `cap` righe vive solleva [PairingsFull] (D699): contate nella
        stessa transazione, o due richieste insieme passerebbero il tetto.
        """
        expires_at = now + ttl
        with self._write() as db:
            (open_now,) = db.execute(
                "SELECT COUNT(*) FROM web_pairings WHERE expires_at > ?", (now.isoformat(),)
            ).fetchone()
            if open_now >= cap:
                raise PairingsFull
            db.execute(
                """
                INSERT INTO web_pairings
                    (pairing_id, browser_pub, browser_mac, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (pairing_id, browser_pub, browser_mac, now.isoformat(), expires_at.isoformat()),
            )
        return expires_at

    def web_pairing(self, *, pairing_id: str, now: datetime) -> tuple[str, str] | None:
        """Pubblica del browser e suo sigillo (D533a), o `None` se non e' vivo."""
        with self._read() as db:
            row = db.execute(
                """
                SELECT browser_pub, browser_mac FROM web_pairings
                 WHERE pairing_id = ? AND expires_at > ?
                """,
                (pairing_id, now.isoformat()),
            ).fetchone()
        if row is None:
            return None
        return str(row["browser_pub"]), str(row["browser_mac"] or "")

    def announce_web_device(
        self,
        *,
        pairing_id: str,
        user_id: str,
        device_pub: str,
        device_mac: str,
        now: datetime,
    ) -> str:
        """Il telefono annuncia la sua pubblica prima della busta (D676).

        `"ok"`, `"missing"` (appaiamento morto o inventato) o `"taken"`.
        **Vale la prima**: una seconda pubblica, o un altro account, sullo stesso
        appaiamento farebbe mostrare al browser un numero che non e' quello del
        telefono di chi inquadra. Ripetere la stessa e' idempotente.
        """
        with self._write() as db:
            row = db.execute(
                """
                SELECT device_pub, device_user_id FROM web_pairings
                 WHERE pairing_id = ? AND expires_at > ?
                """,
                (pairing_id, now.isoformat()),
            ).fetchone()
            if row is None:
                return "missing"
            if row["device_pub"] is not None:
                same = row["device_pub"] == device_pub and row["device_user_id"] == user_id
                return "ok" if same else "taken"
            db.execute(
                """
                UPDATE web_pairings
                   SET device_pub = ?, device_mac = ?, device_user_id = ?
                 WHERE pairing_id = ?
                """,
                (device_pub, device_mac, user_id, pairing_id),
            )
        return "ok"

    def web_pairing_device(self, *, pairing_id: str, now: datetime) -> tuple[str, str, str] | None:
        """Pubblica, sigillo e account del telefono annunciato (D676), o `None`."""
        with self._read() as db:
            row = db.execute(
                """
                SELECT device_pub, device_mac, device_user_id FROM web_pairings
                 WHERE pairing_id = ? AND expires_at > ? AND device_pub IS NOT NULL
                """,
                (pairing_id, now.isoformat()),
            ).fetchone()
        if row is None:
            return None
        return str(row["device_pub"]), str(row["device_mac"] or ""), str(row["device_user_id"])

    def close_web_pairing(self, *, pairing_id: str) -> int:
        """Butta l'appaiamento: il telefono l'ha compiuto, e non serve piu'.

        **L'attesa finisce quando il telefono inquadra**, non quando il browser
        ritira: da quel momento la riga che conta e' la busta, e lasciare qui
        una pubblica del browser non servirebbe a nessuno.
        """
        with self._write() as db:
            return db.execute(
                "DELETE FROM web_pairings WHERE pairing_id = ?", (pairing_id,)
            ).rowcount

    def drop_web_snapshot(self, *, user_id: str) -> int:
        """Straccia la busta: logout, o account che se ne va."""
        with self._write() as db:
            return db.execute("DELETE FROM web_snapshots WHERE user_id = ?", (user_id,)).rowcount

    # -- Il testimone (ADR 0006, D743) --------------------------------------
    #
    # **Chi scrive e' uno solo.** Il browser chiede, il telefono cede o rifiuta,
    # il browser restituisce con le modifiche cifrate, il telefono le applica e
    # riprende. Il server tiene lo stato e i byte, **non apre niente**.

    @staticmethod
    def _baton_row(
        db: sqlite3.Connection, where: str, value: str, now: datetime
    ) -> sqlite3.Row | None:
        # `where` e' una delle due colonne scritte qui sotto, mai un valore di fuori.
        assert where in ("browser_token", "user_id")
        row: sqlite3.Row | None = db.execute(
            f"""
            SELECT user_id, baton, edits_blob, edits_nonce, edits_mac
              FROM web_snapshots
             WHERE {where} = ? AND expires_at > ?
            """,
            (value, now.isoformat()),
        ).fetchone()
        return row

    def web_session_user(self, *, browser_token: str, now: datetime) -> User | None:
        """Di chi e' la sessione web di questo gettone, finche' vive (D752)."""
        with self._read() as db:
            row = self._baton_row(db, "browser_token", browser_token, now)
        return None if row is None else self.user_by_id(str(row["user_id"]))

    def browser_baton(self, *, browser_token: str, now: datetime) -> str | None:
        """Lo stato del testimone visto dal browser, o `None` se la sessione non c'e'."""
        with self._read() as db:
            row = self._baton_row(db, "browser_token", browser_token, now)
        return None if row is None else str(row["baton"] or "device")

    def ask_baton(self, *, browser_token: str, now: datetime) -> str | None:
        """Il browser chiede di scrivere. Restituisce lo stato dopo la domanda.

        **Una domanda sola alla volta**: col testimone gia' chiesto o gia' al
        browser non si posa niente di nuovo. Con le modifiche restituite e non
        ancora riprese non si chiede: due giri si sovrapporrebbero.
        """
        with self._write() as db:
            row = self._baton_row(db, "browser_token", browser_token, now)
            if row is None:
                return None
            state = str(row["baton"] or "device")
            if state in ("device", "refused", "lost", "unsure"):
                db.execute(
                    "UPDATE web_snapshots SET baton = 'asked', baton_at = ? WHERE browser_token = ?",
                    (now.isoformat(), browser_token),
                )
                return "asked"
            return state

    def return_baton(
        self, *, browser_token: str, blob: bytes, nonce: bytes, mac: bytes, now: datetime
    ) -> str:
        """Il browser restituisce: `"ok"`, `"missing"` o `"notHeld"`.

        **Solo chi ha il testimone restituisce.** Un browser a cui il telefono
        l'ha ripreso riceve `notHeld` e **tiene la sua pila** (D416: un guasto
        alla restituzione non la svuota).
        """
        with self._write() as db:
            row = self._baton_row(db, "browser_token", browser_token, now)
            if row is None:
                return "missing"
            if (row["baton"] or "device") != "browser":
                return "notHeld"
            db.execute(
                """
                UPDATE web_snapshots
                   SET baton = 'returned', baton_at = ?,
                       edits_blob = ?, edits_nonce = ?, edits_mac = ?
                 WHERE browser_token = ?
                """,
                (now.isoformat(), blob, nonce, mac, browser_token),
            )
        return "ok"

    def device_baton(self, *, user_id: str, now: datetime) -> dict[str, object] | None:
        """Lo stato del testimone visto dal telefono, con le modifiche se ci sono."""
        with self._read() as db:
            row = self._baton_row(db, "user_id", user_id, now)
        if row is None:
            return None
        return {
            "baton": _device_side(row["baton"]),
            "edits_blob": row["edits_blob"],
            "edits_nonce": row["edits_nonce"],
            "edits_mac": row["edits_mac"],
        }

    def answer_baton(self, *, user_id: str, grant: bool, now: datetime) -> str | None:
        """Il telefono risponde a una domanda. Restituisce lo stato dopo.

        **Si risponde solo a una domanda aperta**: un `grant` su un testimone
        mai chiesto non lo cede, o una risposta vecchia in coda aprirebbe la
        scrittura a un browser che non l'ha chiesta.
        """
        with self._write() as db:
            row = self._baton_row(db, "user_id", user_id, now)
            if row is None:
                return None
            state = _device_side(row["baton"])
            if state != "asked":
                return state
            after = "browser" if grant else "refused"
            db.execute(
                "UPDATE web_snapshots SET baton = ?, baton_at = ? WHERE user_id = ?",
                (after, now.isoformat(), user_id),
            )
            return after

    def reclaim_baton(
        self,
        *,
        user_id: str,
        now: datetime,
        seen: str | None = None,
        applied: bool = True,
    ) -> bool | None:
        """Il telefono riprende il testimone e butta le modifiche gia' lette.

        Vale da ogni stato (ADR 0006 §4: chi ha in mano il device deve poterselo
        riprendere). **Chi chiama ha gia' letto le modifiche**: qui si buttano.
        Con [seen] diverso da `returned` e la riga ormai `returned`, non tocca
        niente e torna `False` (Codex c13-M6): quelle modifiche non le ha lette
        nessuno. **Nella `WHERE`**: un `if` non regge una restituzione in mezzo.
        `None` = nessuna sessione.

        **Dalle restituite il browser sa com'e' andata** (Codex c14-M6, D812):
        lette e applicate → `device` (il browser legge «ritirate»); con
        [applied] falso → `lost` («perse», tiene la pila); senza [seen], da
        un'app che non lo dice → `unsure`. **`baton` NULL e' `device`** (busta
        appena aperta, c15-L1): `NULL <> 'returned'` non e' vero, da cui il
        `COALESCE`.
        """
        with self._write() as db:
            changed: int = db.execute(
                """
                UPDATE web_snapshots
                   SET baton = CASE
                         WHEN COALESCE(baton, 'device') <> 'returned' THEN 'device'
                         WHEN ? IS NULL THEN 'unsure'
                         WHEN ? THEN 'device'
                         ELSE 'lost'
                       END,
                       baton_at = ?,
                       edits_blob = NULL, edits_nonce = NULL, edits_mac = NULL
                 WHERE user_id = ? AND expires_at > ?
                   AND (? IS NULL OR ? = 'returned' OR COALESCE(baton, 'device') <> 'returned')
                """,
                (seen, applied, now.isoformat(), user_id, now.isoformat(), seen, seen),
            ).rowcount
            if changed:
                return True
            alive = db.execute(
                "SELECT 1 FROM web_snapshots WHERE user_id = ? AND expires_at > ?",
                (user_id, now.isoformat()),
            ).fetchone()
        return None if alive is None else False

    def purge_expired_snapshots(self, now: datetime) -> int:
        """Butta le buste scadute (D28).

        **Non serve un logout riuscito perche' una busta sparisca**: basta che
        l'ora passi. E' quel che copre il browser chiuso male, il portatile che
        va in sospensione, la scheda dimenticata aperta — casi in cui nessun
        logout arrivera' mai.
        """
        with self._write() as db:
            gone = db.execute(
                "DELETE FROM web_snapshots WHERE expires_at <= ?", (now.isoformat(),)
            ).rowcount
            # **Anche gli appaiamenti mai compiuti** (D315b): sono l'unica riga
            # di questo giro che un estraneo puo' creare a volonta', e senza la
            # scopa resterebbero li' a fare massa dopo i loro cinque minuti.
            gone += db.execute(
                "DELETE FROM web_pairings WHERE expires_at <= ?", (now.isoformat(),)
            ).rowcount
        return gone

    def _blocked_between(self, one: str, other: str) -> bool:
        """Un blocco in **uno qualunque** dei due versi (D46)."""
        with self._read() as db:
            return _blocked_in(db, one, other)

    def contact_for_match(self, *, reader_id: str, subject_id: str) -> tuple[str, str] | None:
        """Il contatto di `subject_id`, **solo se col lettore c'e' un match**.

        Chiude R16, ed e' l'unico modo di leggere un contatto. `None` quando il
        match non c'e': chi chiama risponde **404 e non 403**, perche' un 403
        direbbe «esiste, ma non e' tuo» — cioe' confermerebbe un match che chi
        chiede non ha diritto di conoscere.

        Il match si **rilegge a ogni richiesta** e non si porta dietro: chi
        ritira il like, o blocca, chiude il contatto da quel momento.
        """
        if not self.matched(reader_id, subject_id):
            return None
        profile = self.community_profile(subject_id)
        if profile is None:
            return None
        return (profile.contact_channel, profile.contact_value)

    def forget_community_member(self, user_id: str) -> None:
        """Uscendo dalla Community non resta niente (V7, R26).

        **E' la condizione a cui ADR 0002 accetta l'eccezione**, non una
        funzione fra le altre: un profilo pubblico che sopravvive all'uscita e'
        esattamente l'archivio che quel documento vieta.

        Cancella **anche blocchi e like in tutte e due i versi**. Quelli emessi
        perche' sono suoi; quelli subiti perche' altrimenti resterebbe una riga
        che nomina una persona uscita — e «X ha bloccato Y» e' un dato su Y
        quanto su X. Un test conta le righe di ogni tabella (R26).

        ⛔ **Le rimozioni di un Moderator non se ne vanno** (D407), come le
        sospensioni (D397c): uscire e rientrare sarebbe il modo di rimettersi in
        vetrina una foto che qualcuno aveva tolto. Non e' una violazione di R26
        — la carta non c'e' piu' e non esce — ma **una riga che sopravvive
        all'uscita**, e per questo sta scritta qui e non solo nella tabella. Se
        ne va per davvero con l'account (`forget_user`).

        **Ogni tabella nuova della Community va aggiunta qui**, nello stesso
        passo che la crea: e' la condizione a cui ADR 0002 accetta l'eccezione,
        e una tabella dimenticata la fa decadere senza rompere niente.
        """
        with self._write() as db:
            db.execute("DELETE FROM community_profiles WHERE user_id = ?", (user_id,))
            db.execute("DELETE FROM community_skills WHERE user_id = ?", (user_id,))
            db.execute("DELETE FROM community_photos WHERE user_id = ?", (user_id,))
            db.execute(
                "DELETE FROM community_photo_keys WHERE owner_id = ? OR reader_id = ?",
                (user_id, user_id),
            )
            db.execute(
                "DELETE FROM community_blocks WHERE blocker_id = ? OR blocked_id = ?",
                (user_id, user_id),
            )
            db.execute(
                "DELETE FROM community_likes WHERE liker_id = ? OR liked_id = ?",
                (user_id, user_id),
            )
            db.execute("DELETE FROM community_like_log WHERE user_id = ?", (user_id,))
            # Gli avvisi di carta cambiata, nei due versi (D578): il legame in
            # transito non sopravvive a chi esce.
            db.execute(
                "DELETE FROM community_card_refreshes WHERE sender_id = ? OR recipient_id = ?",
                (user_id, user_id),
            )
            db.execute(
                "DELETE FROM community_rematch_requests WHERE sender_id = ? OR recipient_id = ?",
                (user_id, user_id),
            )
            # **Le segnalazioni se ne vanno, nei due versi** (D408), al
            # contrario delle rimozioni (D407g). La differenza e' cosa nomina
            # ciascuna: una rimozione dice «un Moderator ha deciso», e deve
            # sopravvivere a chi esce e rientra per non essere aggirabile; una
            # segnalazione dice «questa foto non va bene», e **quella foto
            # uscendo non c'e' piu'** — resterebbe un giudizio su un contenuto
            # che non esiste, cioe' la riga che nomina qualcuno che se n'e'
            # andato (R26). Anche quelle **emesse**: sono sue.
            db.execute(
                "DELETE FROM community_reports WHERE reporter_id = ? OR subject_id = ?",
                (user_id, user_id),
            )

    def forget_user(self, user_id: str, *, now: datetime | None = None) -> None:
        """Cancella l'account: **non resta niente, e non torna** (L6, art. 17).

        Uscire dalla Community (`forget_community_member`) e cancellare
        l'account sono **due cose diverse**, e la prima non implica la seconda:
        si esce dalla Community e si resta invitabili in cordata (D145). Qui
        invece se ne va anche l'identita', e con essa ogni riga che la nomina.

        **Le attivita' di cui era autore si cancellano intere**, con le loro
        operazioni e i loro membri. Non e' una perdita per gli altri: il piano
        ce l'hanno **sul telefono**, perche' il dispositivo e' la fonte di
        verita' e il server e' un canale (ADR 0002). Lasciarle vivere fino alla
        scadenza vorrebbe dire tenere `author_id` e `actor_id` che puntano a
        una persona cancellata — cioe' esattamente la riga che nomina qualcuno
        che se n'e' andato, quel che R26 vieta per la Community.

        **Le domande ai rifugi se ne vanno in tutti e due i versi**: quelle che
        ha fatto perche' sono sue, e quelle che ha **ricevuto** se era un
        rifugio, perche' `refuge_id` punta qui e senza di lui la riga non ha
        piu' un lato.

        **I piani dell'affollamento non si cercano per utente**, e non e' una
        dimenticanza: quella tabella **non sa di chi sia nessuna riga** (D215).
        Ci si arriva dall'attivita' — `row_id` e' `<activity_id>:<n>` — e
        cancellando le attivita' spariscono con loro; quelle dei canali gia'
        chiusi dalle lapidi, e il nome pubblicato dal tag (R99, D615g).

        **L'ordine e' quello delle foreign key, che sono accese**: prima chi
        punta, poi chi e' puntato, e `users` per ultima. Cancellare al
        contrario non lascia dati sporchi — solleva, il che e' meglio, ma solo
        se qualcuno se ne accorge.

        **Ogni tabella nuova che nomini un utente va aggiunta qui**, nello
        stesso passo che la crea: una tabella dimenticata non rompe niente e
        lascia sul server un dato che qualcuno ha chiesto di cancellare. Un
        test conta le righe di ogni tabella, e **cerca le tabelle invece di
        nominarle** (D238), o dimenticarne una qui vorrebbe dire dimenticarla
        anche nel test.

        **Prima si scrive l'id nel file delle cancellazioni** (D624), forzato
        su disco: se poi la cancellazione fallisce, il prossimo avvio la
        rifa' — e la persona l'aveva chiesta. Al contrario, una cancellazione
        senza riga sparirebbe col primo ripristino. Un file che non si scrive
        **ferma la cancellazione** con l'errore, invece di tacere.
        """
        self._remember_forgotten(user_id)
        self._forget(user_id, now=now)

    def _remember_forgotten(self, user_id: str) -> None:
        if self._forgotten is None:
            return
        with open(self._forgotten, "a", encoding="utf-8") as journal:
            journal.write(f"{user_id}\n")
            journal.flush()
            os.fsync(journal.fileno())

    def replay_forgotten(self) -> list[str]:
        """Ricancella chi e' nel file ma di nuovo nel database (D624).

        Torna gli id ricancellati: vuoto in ogni avvio normale. Solo l'id, nel
        file: nessun nome, nessun recapito di chi se n'e' andato.
        """
        if self._forgotten is None or not os.path.exists(self._forgotten):
            return []
        with open(self._forgotten, encoding="utf-8") as journal:
            wanted = {line.strip() for line in journal if line.strip()}
        again = [user_id for user_id in sorted(wanted) if self.user_by_id(user_id) is not None]
        for user_id in again:
            self._forget(user_id, now=None)
        return again

    def _forget(self, user_id: str, *, now: datetime | None) -> None:
        with self._write() as db:
            # Prima la Community, che ha un smontaggio suo: le stesse cinque
            # tabelle, e i blocchi e i like **in tutti e due i versi**.
            # **La sospensione se ne va con l'account, non con la Community**
            # (D397): uscire dalla Community non la toglie — sarebbe il modo di
            # togliersela da soli —, ma qui la persona non c'e' piu', e la FK
            # verso `users` non reggerebbe una riga orfana.
            suspended = db.execute(
                "SELECT s.reason, s.suspended_by, s.suspended_at, u.email "
                "FROM community_suspensions s JOIN users u ON u.user_id = s.user_id "
                "WHERE s.user_id = ?",
                (user_id,),
            ).fetchone()
            if suspended is not None:
                db.execute(
                    "INSERT OR REPLACE INTO suspended_emails "
                    "(email_mac, reason, suspended_by, suspended_at) VALUES (?, ?, ?, ?)",
                    (
                        self._email_mac(suspended["email"]),
                        suspended["reason"],
                        suspended["suspended_by"],
                        suspended["suspended_at"],
                    ),
                )
            db.execute("DELETE FROM community_suspensions WHERE user_id = ?", (user_id,))
            # **Anche le rimozioni** (D407): la FK verso `users` le rende righe
            # che puntano contro, e cancellare l'utente senza toglierle
            # fallirebbe. Chi se ne va porta via anche cio' che gli era stato
            # tolto — non resta uno strascico intestato a un id che non esiste.
            db.execute("DELETE FROM community_takedowns WHERE user_id = ?", (user_id,))
            # **Le segnalazioni nei due versi** (D408): quelle che ha mandato
            # perche' sono sue, quelle che ha ricevuto perche' altrimenti
            # resterebbe una riga che nomina una persona cancellata — e la FK
            # non lo permetterebbe comunque.
            db.execute(
                "DELETE FROM community_reports WHERE reporter_id = ? OR subject_id = ?",
                (user_id, user_id),
            )
            # Annotazioni (D891): le note restano, sono anonime; se ne vanno
            # il conto degli invii e le segnalazioni che ha mandato.
            db.execute("DELETE FROM route_note_counts WHERE user_id = ?", (user_id,))
            db.execute("DELETE FROM route_note_reports WHERE reporter_id = ?", (user_id,))
            db.execute("DELETE FROM community_profiles WHERE user_id = ?", (user_id,))
            db.execute("DELETE FROM community_skills WHERE user_id = ?", (user_id,))
            db.execute("DELETE FROM community_photos WHERE user_id = ?", (user_id,))
            db.execute(
                "DELETE FROM community_photo_keys WHERE owner_id = ? OR reader_id = ?",
                (user_id, user_id),
            )
            db.execute(
                "DELETE FROM community_blocks WHERE blocker_id = ? OR blocked_id = ?",
                (user_id, user_id),
            )
            db.execute(
                "DELETE FROM community_likes WHERE liker_id = ? OR liked_id = ?",
                (user_id, user_id),
            )
            db.execute("DELETE FROM account_plans WHERE user_id = ?", (user_id,))
            db.execute("DELETE FROM receipt_claims WHERE user_id = ?", (user_id,))
            db.execute("DELETE FROM shared_items WHERE author_id = ?", (user_id,))
            db.execute("DELETE FROM community_like_log WHERE user_id = ?", (user_id,))
            db.execute(
                "DELETE FROM community_card_refreshes WHERE sender_id = ? OR recipient_id = ?",
                (user_id, user_id),
            )
            db.execute(
                "DELETE FROM community_rematch_requests WHERE sender_id = ? OR recipient_id = ?",
                (user_id, user_id),
            )

            # Le attivita' che ha scritto, intere. `author_id` non ha una
            # foreign key dichiarata, quindi niente qui fallirebbe da se': la
            # ragione per cui se ne vanno e' quella scritta sopra, non un
            # vincolo del database.
            authored = [
                row["activity_id"]
                for row in db.execute(
                    "SELECT activity_id FROM shared_activities WHERE author_id = ?",
                    (user_id,),
                ).fetchall()
            ]
            for activity_id in authored:
                # Prima i figli, come in `purge_expired`.
                db.execute(f"DELETE FROM crowding_plans WHERE {_PLANS_OF}", _plans_of(activity_id))
                db.execute("DELETE FROM operations WHERE activity_id = ?", (activity_id,))
                db.execute("DELETE FROM activity_members WHERE activity_id = ?", (activity_id,))
                db.execute("DELETE FROM shared_activities WHERE activity_id = ?", (activity_id,))

            # **I canali gia' chiusi lasciano righe d'affollamento** se lo
            # erano prima di D615g: si trovano dalle lapidi, e prima di
            # neutralizzarle, o la chiave se ne va (R99).
            for row in db.execute(
                "SELECT activity_id FROM channel_tombstones WHERE author_id = ?", (user_id,)
            ).fetchall():
                db.execute(
                    f"DELETE FROM crowding_plans WHERE {_PLANS_OF}", _plans_of(row["activity_id"])
                )
            # E il nome pubblicato, per tag: e' lui a nominare la persona.
            tag = db.execute("SELECT user_tag FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if tag is not None:
                db.execute("DELETE FROM crowding_plans WHERE user_tag = ?", (tag["user_tag"],))

            # **Le lapidi restano, senza nome** (R96, D615d): cancellate, un ex
            # compagno riapriva lo stesso id e riscriveva il piano sui telefoni
            # di chi l'aveva ricevuto. `NOBODY` non e' l'id di nessuno, quindi
            # quell'id non lo riapre piu' nessuno fino a `TOMBSTONE_TTL`.
            db.execute(
                "UPDATE channel_tombstones SET author_id = ? WHERE author_id = ?",
                (NOBODY, user_id),
            )
            stamp = (now or datetime.now(UTC)).isoformat()
            for activity_id in authored:
                db.execute(
                    "INSERT OR REPLACE INTO channel_tombstones (activity_id, author_id, closed_at) "
                    "VALUES (?, ?, ?)",
                    (activity_id, NOBODY, stamp),
                )

            # Dove era ospite e non padrone di casa: la sua riga se ne va,
            # l'attivita' di un altro resta. Il piano non e' suo.
            db.execute("DELETE FROM activity_members WHERE user_id = ?", (user_id,))

            # Le operazioni che ha scritto **dentro attivita' altrui**: quelle
            # delle sue sono gia' andate col padre. Restare vorrebbe dire un
            # `actor_id` che nomina chi non c'e' piu'.
            db.execute("DELETE FROM operations WHERE actor_id = ?", (user_id,))

            db.execute(
                "UPDATE refuge_registry SET handover_from = NULL WHERE handover_from = ?",
                (user_id,),
            )
            db.execute(
                "DELETE FROM enquiries WHERE asker_id = ? OR refuge_id = ?",
                (user_id, user_id),
            )
            db.execute(
                "DELETE FROM crowding_notices WHERE refuge_id = ? OR recipient_id = ?",
                (user_id, user_id),
            )

            db.execute("DELETE FROM web_snapshots WHERE user_id = ?", (user_id,))
            # Un appaiamento che il suo telefono ha annunciato (D676) lo nomina.
            db.execute("DELETE FROM web_pairings WHERE device_user_id = ?", (user_id,))
            db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            # I suoi tag a riposo (D698) lo nominano: chi se ne va li libera.
            db.execute("DELETE FROM resting_tags WHERE user_id = ?", (user_id,))

            # I magic link non hanno `user_id`: si tengono per email, ed e'
            # l'email che li lega. Non toglierli lascerebbe in giro un link che
            # **ricrea l'account** al primo click, cioe' una cancellazione che
            # si annulla da se'.
            email = db.execute("SELECT email FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if email is not None:
                db.execute("DELETE FROM magic_links WHERE email = ?", (email["email"],))
                # Una chiusura permanente ha l'email in chiaro (D702f).
                db.execute(
                    "DELETE FROM login_lockouts WHERE email_mac = ?",
                    (self._email_mac(email["email"]),),
                )

            db.execute("DELETE FROM users WHERE user_id = ?", (user_id,))

    def block(self, *, blocker_id: str, blocked_id: str, now: datetime) -> None:
        """Blocca qualcuno (D46). Rifarlo non fa danno: e' la stessa riga.

        **I like fra i due si cancellano, non si nascondono.** Il filtro in
        lettura (`_blocked_between`) basta finche' il blocco c'e', ma i due like
        restavano sotto: togliendo il blocco il match **tornava**, e due persone
        che avevano sciolto un contatto se lo ritrovavano attivo senza che
        nessuna delle due l'avesse chiesto di nuovo. Cancellarli qui e' l'unica
        forma in cui «sbloccare non e' tornare indietro» e' vera nei dati e non
        solo nella query che li legge.

        **Anche avvisi di carta e richieste di rimatch** (Codex ciclo 10,
        L3-4): filtrati in lettura, allo sblocco riapparivano.
        """
        with self._write() as db:
            for table in ("community_card_refreshes", "community_rematch_requests"):
                db.execute(
                    f"""
                    DELETE FROM {table}
                     WHERE (sender_id = ? AND recipient_id = ?)
                        OR (sender_id = ? AND recipient_id = ?)
                    """,
                    (blocker_id, blocked_id, blocked_id, blocker_id),
                )
            db.execute(
                """
                INSERT OR REPLACE INTO community_blocks (blocker_id, blocked_id, blocked_at)
                VALUES (?, ?, ?)
                """,
                (blocker_id, blocked_id, now.isoformat()),
            )
            db.execute(
                """
                DELETE FROM community_likes
                 WHERE (liker_id = ? AND liked_id = ?)
                    OR (liker_id = ? AND liked_id = ?)
                """,
                (blocker_id, blocked_id, blocked_id, blocker_id),
            )
            db.execute(
                """
                DELETE FROM community_photo_keys
                 WHERE (owner_id = ? AND reader_id = ?)
                    OR (owner_id = ? AND reader_id = ?)
                """,
                (blocker_id, blocked_id, blocked_id, blocker_id),
            )

    def plans_between(
        self, *, route: str, wall: str, first: datetime, last: datetime
    ) -> list[CrowdingPlan]:
        """Le righe di una via in un intervallo di giorni (D263).

        Serve al **calendario** dell'affollamento, che chiede un mese: trentun
        richieste a `plans_on` sarebbero trentun giri per disegnare una griglia
        sola.

        Come `plans_on`, **restituisce le righe senza contarle**: il conteggio
        con la tolleranza sta nel dominio, e farlo in SQL ne terrebbe una
        seconda versione invisibile a chi legge la prima (R24).
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT * FROM crowding_plans
                 WHERE route = ? AND wall = ? AND day >= ? AND day <= ?
                """,
                (route, wall, day_key(first), day_key(last)),
            ).fetchall()

        return [
            CrowdingPlan(
                row_id=row["row_id"],
                route=row["route"],
                wall=row["wall"],
                day=datetime.fromisoformat(row["day"]),
                attack_from=(
                    datetime.fromisoformat(row["attack_from"]) if row["attack_from"] else None
                ),
                attack_to=(datetime.fromisoformat(row["attack_to"]) if row["attack_to"] else None),
                is_fallback=bool(row["is_fallback"]),
                user_tag=row["user_tag"],
                people=_people_of(row),
            )
            for row in rows
        ]

    def plans_on_wall(self, *, wall: str, day: datetime) -> list[CrowdingPlan]:
        """Le righe di **tutta una parete** in un giorno (D280).

        E' la domanda della schermata dell'affollamento da quando si sceglie
        una parete invece di una via: quante cordate e quante persone su
        **ciascuna** delle sue vie. Chiedere via per via sarebbe un giro per
        via, e le vie di una parete sono decine.

        **La parete e' la chiave, e la via si legge dalla riga**: raggruppare
        e' di chi chiama, come per `plans_between` — qui si restituiscono le
        righe senza contarle, che e' la regola di R24.

        Una parete vuota non e' un errore: nessuno ha dichiarato niente li'
        quel giorno, e la lista vuota lo dice.
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT * FROM crowding_plans
                 WHERE wall = ? AND day = ?
                """,
                (wall, day_key(day)),
            ).fetchall()

        return [
            CrowdingPlan(
                row_id=row["row_id"],
                route=row["route"],
                wall=row["wall"],
                day=datetime.fromisoformat(row["day"]),
                attack_from=(
                    datetime.fromisoformat(row["attack_from"]) if row["attack_from"] else None
                ),
                attack_to=(datetime.fromisoformat(row["attack_to"]) if row["attack_to"] else None),
                is_fallback=bool(row["is_fallback"]),
                user_tag=row["user_tag"],
                people=_people_of(row),
            )
            for row in rows
        ]

    def unblock(self, *, blocker_id: str, blocked_id: str) -> None:
        """Toglie il blocco (D46). Toglierlo due volte non fa danno.

        **Non rimette i like che il blocco aveva sciolto**: quelli erano stati
        cancellati, e sbloccare e' smettere di impedire — non tornare indietro.
        Chi si rivuole ricomincia dal mazzo, come chiunque altro.
        """
        with self._write() as db:
            db.execute(
                "DELETE FROM community_blocks WHERE blocker_id = ? AND blocked_id = ?",
                (blocker_id, blocked_id),
            )

    def community_cards(
        self, reader_id: str, *, now: datetime | None = None
    ) -> list[CommunityProfile]:
        """Le carte che uno puo' vedere, **senza contatti** (ADR 0005 §3, §4).

        Tre esclusioni, e nessuna e' cosmetica:

        - **chi non e' in Community non compare**, per costruzione: qui dentro
          ci sono solo i profili pubblicati;
        - **chi legge non vede se stesso** — sfogliare la propria carta non e'
          una cosa che serva, e in mezzo alle altre e' rumore;
        - **il blocco vale nei due versi** (D46): chi hai bloccato non lo vedi,
          e chi ti ha bloccato non ti mostra la sua carta. Sta **qui e non nel
          device**, o sarebbe nascondere un pulsante (S1).

        Il contatto **non esce**: `_to_community_card` lo lascia vuoto, e non e'
        una svista da correggere — e' D42.

        **Al piu' `CARDS_PER_DAY` carte al giorno per chi legge** (D635, B2):
        con [now], la scelta e' un ordine pseudo-casuale fissato da lettore e
        giorno, quindi richiamare restituisce le **stesse** carte e non altre.
        Non si scrive chi ha visto chi: il tetto non tiene stato, e un
        registro delle visite sarebbe un archivio peggiore di quello che
        protegge.
        """
        with self._read() as db:
            rows = db.execute(
                """
                SELECT * FROM community_profiles
                 WHERE user_id != ?
                   AND user_id NOT IN (
                        SELECT blocked_id FROM community_blocks WHERE blocker_id = ?
                        UNION
                        SELECT blocker_id FROM community_blocks WHERE blocked_id = ?
                   )
                   -- **La carta di un sospeso non esce** (D397): la guardia
                   -- degli endpoint chiude cio' che il sospeso *manda*, questa
                   -- riga cio' che *riceve chi lo guarda*. Sta nella `WHERE` e
                   -- non in un filtro dopo, per la ragione di D368: una lista
                   -- gia' letta che si pota in Python e' una lista che qualcuno
                   -- prima o poi legge senza potare.
                   AND user_id NOT IN (SELECT user_id FROM community_suspensions)
                 ORDER BY joined_at
                """,
                (reader_id, reader_id, reader_id),
            ).fetchall()
            if now is not None and len(rows) > CARDS_PER_DAY:
                day = now.astimezone(UTC).date().isoformat()
                chosen = set(
                    sorted(
                        (row["user_id"] for row in rows),
                        key=lambda user_id: hashlib.sha256(
                            f"{reader_id}|{day}|{user_id}".encode()
                        ).digest(),
                    )[:CARDS_PER_DAY]
                )
                rows = [row for row in rows if row["user_id"] in chosen]
            # **Le capacita' in una query sola, non una per carta** (regola
            # 110): sfogliare la Community aprirebbe altrimenti una lettura per
            # ogni persona in elenco.
            by_user = self._skills_by_user(db, [row["user_id"] for row in rows])
        return [
            replace(_to_community_card(row), skills=by_user.get(row["user_id"], ())) for row in rows
        ]

    def _skills_by_user(
        self, db: sqlite3.Connection, user_ids: list[str]
    ) -> dict[str, tuple[CommunitySkill, ...]]:
        """Le capacita' di piu' persone, raccolte per utente."""
        if not user_ids:
            return {}
        marks = ",".join("?" * len(user_ids))
        found: dict[str, tuple[CommunitySkill, ...]] = {}
        for row in db.execute(
            f"SELECT * FROM community_skills WHERE user_id IN ({marks}) ORDER BY rowid",
            user_ids,
        ).fetchall():
            found[row["user_id"]] = found.get(row["user_id"], ()) + (_to_skill(row),)
        return found

    # --- console: operatori, sessioni, registro (D363) ---------------------

    def operator_by_email(self, email: str) -> Operator | None:
        return self._operator("SELECT * FROM operators WHERE email = ?", (email,))

    def operator_by_id(self, operator_id: str) -> Operator | None:
        return self._operator("SELECT * FROM operators WHERE operator_id = ?", (operator_id,))

    def _operator(self, sql: str, args: tuple[str, ...]) -> Operator | None:
        with self._read() as db:
            row = db.execute(sql, args).fetchone()
        if row is None:
            return None
        return Operator(
            operator_id=row["operator_id"],
            role=AdminRole(row["role"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            revoked_at=(datetime.fromisoformat(row["revoked_at"]) if row["revoked_at"] else None),
        )

    def create_operator(
        self, *, operator_id: str, email: str, role: AdminRole, now: datetime
    ) -> Operator:
        """Insedia un operatore.

        **Non c'e' nessun endpoint che porti qui senza essere gia' Admin** (S3):
        il primo si crea con lo stesso gesto con cui si crea il database, e
        ogni successivo passa da `Power.roles_assign`, che vuole quattro occhi
        (S6) e un motivo (S7).
        """
        with self._write() as db:
            db.execute(
                "INSERT INTO operators (operator_id, email, role, created_at) VALUES (?, ?, ?, ?)",
                (operator_id, email, role.value, now.isoformat()),
            )
        return Operator(operator_id=operator_id, role=role, created_at=now)

    def active_admins(self, *, excluding: str | None = None) -> int:
        """Quanti Admin in servizio, eventualmente senza contarne uno (D401).

        Serve a non restare senza: un sistema senza Admin **non si ripara da
        dentro** — si torna a `tools/insedia_operatore.py`, cioe' all'accesso
        alla macchina. `excluding` e' l'operatore che si sta per togliere o
        declassare, e si conta **come se il gesto fosse gia' avvenuto**.
        """
        sql = "SELECT COUNT(*) AS n FROM operators WHERE role = ? AND revoked_at IS NULL"
        args: tuple[str, ...] = (AdminRole.admin.value,)
        if excluding is not None:
            sql += " AND operator_id <> ?"
            args += (excluding,)
        with self._read() as db:
            return int(db.execute(sql, args).fetchone()["n"])

    def set_operator_role(self, *, operator_id: str, role: AdminRole) -> Operator | None:
        """Cambia il ruolo, o torna `None` se non c'e' o e' gia' revocato.

        **`revoked_at IS NULL` sta nella `WHERE`**, non in un `if` prima: fra il
        controllo e la scrittura ci sta la revoca di qualcun altro, e rimettere
        un ruolo a un revocato lo farebbe rientrare.
        """
        with self._write() as db:
            if role is not AdminRole.admin:
                _refuse_last_admin(db, operator_id)
            changed = db.execute(
                "UPDATE operators SET role = ? WHERE operator_id = ? AND revoked_at IS NULL",
                (role.value, operator_id),
            ).rowcount
        return self.operator_by_id(operator_id) if changed else None

    def is_sole_operator(self, operator_id: str) -> bool:
        """Nessun altro operatore in servizio (D564): Admin o Moderator,
        revocati esclusi."""
        with self._read() as db:
            row = db.execute(
                "SELECT 1 FROM operators WHERE revoked_at IS NULL AND operator_id <> ? LIMIT 1",
                (operator_id,),
            ).fetchone()
        return row is None

    def is_sole_admin(self, operator_id: str) -> bool:
        """Nessun altro **Admin** in servizio (D725): per gli avvisi i
        Moderator non contano, perche' non potrebbero approvare comunque."""
        with self._read() as db:
            row = db.execute(
                "SELECT 1 FROM operators WHERE revoked_at IS NULL AND role = ? "
                "AND operator_id <> ? LIMIT 1",
                (AdminRole.admin.value, operator_id),
            ).fetchone()
        return row is None

    def revoke_operator(self, *, operator_id: str, now: datetime) -> Operator | None:
        """Toglie il ruolo e **chiude le sessioni aperte**, o torna `None`.

        Le due cose insieme, nella stessa transazione: la colonna dice che non
        e' piu' operatore, ma un gettone gia' emesso resterebbe valido fino alla
        scadenza — mezz'ora di console a chi e' stato appena revocato. La
        guardia lo fermerebbe comunque (`is_active`), e proprio per questo
        lasciare il gettone in tabella sarebbe una riga che non serve a niente
        se non a confondere chi legge il registro.

        **Non e' idempotente**: chi e' gia' revocato torna `None`, perche' la
        `WHERE` non lo trova. Revocare due volte non e' un gesto da registrare
        come riuscito.
        """
        with self._write() as db:
            _refuse_last_admin(db, operator_id)
            changed = db.execute(
                "UPDATE operators SET revoked_at = ? WHERE operator_id = ? AND revoked_at IS NULL",
                (now.isoformat(), operator_id),
            ).rowcount
            if changed:
                db.execute("DELETE FROM operator_sessions WHERE operator_id = ?", (operator_id,))
        return self.operator_by_id(operator_id) if changed else None

    # -- il registro dei rifugi (D403) ------------------------------------

    # -- chi cerca una persona, e cosa ne vede (D439) -----------------------

    def find_people(self, *, query: str, limit: int = 25) -> list[dict[str, object]]:
        """Cerca per `@userTag` o email. **Solo l'identita' minima.**

        **Non e' un elenco di tutti**: senza `query` non torna niente. Un
        pulsante « mostra tutti » darebbe a chi entra in console l'anagrafica
        intera in un colpo, che e' precisamente il bottino che R17 teme — e chi
        amministra parte sempre da **una** persona di cui sa gia' qualcosa.
        """
        wanted = tag_key(query)
        # **Almeno tre caratteri, e `%` `_` sono lettere** (D642): `q=%` o
        # `q=a` davano 25 persone qualunque, cioe' l'anagrafica a pagine.
        if len(wanted) < PEOPLE_MIN_QUERY:
            return []
        escaped = wanted.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        with self._read() as db:
            rows = db.execute(
                "SELECT user_id, user_tag, email, created_at FROM users "
                "WHERE lower(user_tag) LIKE ? ESCAPE '\\' OR lower(email) LIKE ? ESCAPE '\\' "
                "ORDER BY user_tag LIMIT ?",
                (like, like, limit),
            ).fetchall()
        return [
            {
                "user_id": row["user_id"],
                "user_tag": row["user_tag"],
                "email": row["email"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def person_sheet(self, user_id: str, now: datetime) -> dict[str, object] | None:
        """Il foglio di una persona: **elenco positivo** (D439a).

        Ogni voce che esce e' nominata qui una per una. **La posizione di D207
        non compare perche' nessuna query la nomina**, non perche' un filtro la
        tolga: un elenco negativo lascerebbe entrare da sola una colonna nuova,
        ed e' cosi' che S5 si viola senza accorgersene.

        **Delle attivita' condivise esce il numero, mai le righe** (D439c): chi
        leggesse i piani saprebbe dove sono le persone.
        """
        with self._read() as db:
            person = db.execute(
                "SELECT user_id, user_tag, email, created_at FROM users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if person is None:
                return None

            # L'ultimo accesso **si ricava**, non si conserva: `sessions` ha
            # gia' la data di apertura, e una colonna nuova su `users` sarebbe
            # un dato in piu' da custodire per dire quel che si sa gia'.
            seen = db.execute(
                "SELECT max(created_at) AS last, "
                "sum(CASE WHEN expires_at > ? THEN 1 ELSE 0 END) AS live "
                "FROM sessions WHERE user_id = ?",
                (now.isoformat(), user_id),
            ).fetchone()

            suspension = db.execute(
                "SELECT reason, suspended_by, suspended_at FROM community_suspensions "
                "WHERE user_id = ?",
                (user_id,),
            ).fetchone()

            community = db.execute(
                "SELECT 1 FROM community_profiles WHERE user_id = ?", (user_id,)
            ).fetchone()

            # Un `@rifTag` verificato: la stessa persona puo' essere un rifugio.
            refuge = db.execute(
                "SELECT tag FROM refuge_registry WHERE tag = lower(?)",
                (person["user_tag"].lstrip("@"),),
            ).fetchone()

            shared = db.execute(
                "SELECT count(*) AS n FROM shared_activities "
                "WHERE author_id = ? AND revoked_at IS NULL AND expires_at > ?",
                (user_id, now.isoformat()),
            ).fetchone()

            held = db.execute(
                "SELECT plan, expires_at, store FROM account_plans WHERE user_id = ?",
                (user_id,),
            ).fetchone()

        return {
            "user_id": person["user_id"],
            "user_tag": person["user_tag"],
            "email": person["email"],
            "created_at": person["created_at"],
            "last_seen_at": seen["last"] if seen is not None else None,
            "live_sessions": int(seen["live"] or 0) if seen is not None else 0,
            "in_community": community is not None,
            "is_refuge": refuge is not None,
            "shared_activities": int(shared["n"] or 0) if shared is not None else 0,
            "plan": _sheet_plan(held, now),
            "suspension": (
                None
                if suspension is None
                else {
                    "reason": suspension["reason"],
                    "suspended_by": suspension["suspended_by"],
                    "suspended_at": suspension["suspended_at"],
                }
            ),
        }

    def refuge_registry(self) -> dict[str, str]:
        """Quali tag sono di un rifugio, e di chi. Tag e email minuscoli.

        Stessa forma di cio' che `refuges.registry()` restituiva leggendo
        l'ambiente: chi chiama non si accorge di dove arrivi il dato, ed e' il
        punto di D196 («il resto non cambia»).
        """
        with self._read() as db:
            return {
                row["tag"]: row["email"]
                for row in db.execute("SELECT tag, email FROM refuge_registry")
            }

    def refuge_registry_is_empty(self) -> bool:
        """Se non c'e' nessun rifugio. **La sola domanda che il seme si fa.**"""
        with self._read() as db:
            return db.execute("SELECT 1 FROM refuge_registry LIMIT 1").fetchone() is None

    def company_registry(self) -> dict[str, str]:
        """Quali tag sono di un'azienda, e di chi. Tag e email minuscoli.

        Stessa forma di `refuge_registry()`, e per la stessa ragione: chi
        chiama vuole sapere che tipo di account spetta a una casella, non da
        quale tabella si sia guardato (D454a).
        """
        with self._read() as db:
            return {
                row["tag"]: row["email"]
                for row in db.execute("SELECT tag, email FROM company_registry")
            }

    def user_role_of(self, email: str) -> bool | None:
        """Se [email] ha il ruolo Utente **secondo i registri** (spec ruoli).

        `None`: in nessun registro, quindi solo Utente. Altrimenti vince
        l'acceso fra le sue righe.
        """
        wanted = email.strip().lower()
        with self._read() as db:
            rows = db.execute(
                "SELECT user_role FROM refuge_registry WHERE email = ? "
                "UNION ALL SELECT user_role FROM company_registry WHERE email = ?",
                (wanted, wanted),
            ).fetchall()
        if not rows:
            return None
        return any(row["user_role"] for row in rows)

    def registry_user_role(self, table: Registry, tag: str) -> bool:
        """«Anche Utente» sulla **riga** [tag] di [table]: quel che la console
        scrive, non l'OR della mail (`user_role_of`)."""
        with self._read() as db:
            row = db.execute(
                f"SELECT user_role FROM {table.value} WHERE tag = ?", (tag_key(tag),)
            ).fetchone()
        return bool(row is not None and row["user_role"])

    def company_name(self, tag: str) -> str | None:
        """Il nome esteso di un'azienda, o `None` se il tag non e' registrato.

        **Non ricade su nessun ripiego**: un nome inventato comparirebbe sotto
        gli oggetti pubblicati, e chi legge una vetrina crederebbe che a
        pubblicare sia stato qualcuno che non esiste.
        """
        with self._read() as db:
            row = db.execute(
                "SELECT name FROM company_registry WHERE tag = ?",
                (tag_key(tag),),
            ).fetchone()
        return str(row["name"]) if row is not None else None

    def company_kinds(self, tag: str) -> frozenset[str]:
        """Le vetrine in cui [tag] puo' pubblicare (D832e). Vuoto se nessuna."""
        with self._read() as db:
            row = db.execute(
                "SELECT kinds FROM company_registry WHERE tag = ?",
                (tag_key(tag),),
            ).fetchone()
        if row is None:
            return frozenset()
        return frozenset(k for k in str(row["kinds"]).split(";") if k)

    def verify_company(
        self,
        *,
        tag: str,
        email: str,
        name: str,
        verified_by: str | None,
        now: datetime,
        kinds: Iterable[str] | None = None,
        user_role: bool | None = None,
    ) -> None:
        """Registra (o riassegna) il tag di un'azienda.

        Un marchio cambia di mano, e la casella intestataria con lui. Chi lo fa
        lo fa da console, e il registro dice chi e quando.

        **`user_role` a `None`** come in `verify_refuge` (`_KEPT_USER_ROLE`).

        **`kinds` a `None` lascia le vetrine com'erano** (D832e): un caricamento
        da file (D632) non le porta, e riassegnare una casella non deve chiudere
        le vetrine in silenzio.
        """
        clean = tag_key(tag)
        with self._write() as db:
            db.execute(
                "INSERT INTO company_registry "
                "(tag, email, name, verified_by, verified_at, kinds, user_role) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(tag) DO UPDATE SET email = excluded.email, name = excluded.name, "
                "verified_by = excluded.verified_by, verified_at = excluded.verified_at, "
                f"user_role = {_KEPT_USER_ROLE.format(table='company_registry')}",
                (
                    clean,
                    email.strip().lower(),
                    name.strip(),
                    verified_by,
                    now.isoformat(),
                    ";".join(sorted(set(kinds or ()))),
                    int(bool(user_role)),
                    user_role,
                ),
            )
            if kinds is not None:
                db.execute(
                    "UPDATE company_registry SET kinds = ? WHERE tag = ?",
                    (";".join(sorted(set(kinds))), clean),
                )

    def verify_refuge(
        self,
        *,
        tag: str,
        email: str,
        verified_by: str | None,
        now: datetime,
        user_role: bool | None = None,
    ) -> None:
        """Registra (o riassegna) un `@rifTag`.

        **Riassegnare e' un upsert e non un errore** (`user_role` a `None` lascia
        il valore com'era, ma **non lo passa a un'altra casella**: vedi
        `_KEPT_USER_ROLE`): un rifugio
        cambia gestione, e la casella intestataria con lui (D196: «un cambio di
        gestione passa l'account, non la persona»). Chi lo fa lo fa da console,
        con `refuge_verify`, e il registro dice chi e quando.
        """
        key = tag_key(tag)
        with self._write() as db:
            # **Cambio di gestione: quel che legge passa alla nuova** (D901,
            # Codex c17-M3). Prima la vecchia leggeva ancora le cordate col
            # rifugio, e le domande in attesa non le vedeva nessuno.
            before = db.execute(
                "SELECT email, handover_from FROM refuge_registry WHERE tag = ?", (key,)
            ).fetchone()
            handover: str | None = None
            if before is not None and before["email"] != email.strip().lower():
                outgoing = db.execute(
                    "SELECT user_id FROM users WHERE lower(email) = ?", (before["email"],)
                ).fetchone()
                handover = outgoing["user_id"] if outgoing else before["handover_from"]
                incoming = db.execute(
                    "SELECT user_id FROM users WHERE lower(email) = ?", (email.strip().lower(),)
                ).fetchone()
                if handover is not None and incoming is not None:
                    _hand_over_refuge(db, handover, incoming["user_id"])
                    _hand_over_refuge(db, _parked(key), incoming["user_id"], enquiries=False)
                    handover = None
                elif handover is not None:
                    # Senza account la nuova non si puo' nominare: le cordate
                    # aspettano su un segnaposto, e la vecchia smette subito di
                    # leggere. Le domande restano a lei, che non le legge piu'
                    # (`is_refuge_email`, D532d).
                    _hand_over_refuge(db, handover, _parked(key), enquiries=False)
            elif before is not None:
                handover = before["handover_from"]
            # La gestione di prima di D842 porta ancora il tag del registro
            # (D442): passando la casella prende un tag di passaggio, da
            # scegliere (D897, Codex c16-M2). Nella stessa transazione: a meta'
            # resterebbe senza registro o col tag di un altro.
            old = db.execute(
                "SELECT u.user_id FROM users u JOIN refuge_registry r ON r.tag = u.user_tag "
                "WHERE r.tag = ? AND lower(u.email) = r.email AND r.email <> ?",
                (key, email.strip().lower()),
            ).fetchone()
            if old is not None:
                while True:
                    spare = f"{key[:10]}_{secrets.token_hex(2)}"
                    if (
                        db.execute("SELECT 1 FROM users WHERE user_tag = ?", (spare,)).fetchone()
                        is None
                    ):
                        break
                db.execute(
                    "UPDATE users SET user_tag = ?, tag_chosen_at = NULL WHERE user_id = ?",
                    (spare, old["user_id"]),
                )
            db.execute(
                "INSERT INTO refuge_registry (tag, email, verified_by, verified_at, user_role) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (tag) DO UPDATE SET "
                "email = excluded.email, verified_by = excluded.verified_by, "
                "verified_at = excluded.verified_at, "
                f"user_role = {_KEPT_USER_ROLE.format(table='refuge_registry')}",
                (
                    key,
                    email.strip().lower(),
                    verified_by,
                    now.isoformat(),
                    int(bool(user_role)),
                    user_role,
                ),
            )
            db.execute(
                "UPDATE refuge_registry SET handover_from = ? WHERE tag = ?", (handover, key)
            )

    def unverify_company(self, tag: str) -> bool:
        """Toglie il tag di un'azienda dal registro. Falso se non c'era.

        **Non tocca quel che l'azienda ha gia' pubblicato**: le sue righe
        portano `company_tag` (D832f) e si ritirano dal registro `showcase`. Il
        gesto e' percio' reversibile — si rimette il tag e l'azienda ripubblica
        — ed e' la ragione per cui `company_verify` sta fuori da `FOUR_EYES`.

        **Vale dalla prossima pubblicazione, non dalla prossima sessione**:
        `may_publish` interroga il registro a ogni pubblicazione (S1), quindi
        una sessione aperta non continua a pubblicare a nome di un tag tolto.
        """
        with self._write() as db:
            cursor = db.execute(
                "DELETE FROM company_registry WHERE tag = ?",
                (tag_key(tag),),
            )
            return cursor.rowcount > 0

    def unverify_refuge(self, tag: str) -> bool:
        """Toglie un `@rifTag` dal registro. Falso se non c'era.

        **Si cancella, al contrario di un operatore** (D401a), e la differenza
        sta in cosa nomina il registro: li' `operator_id` deve sopravvivere
        perche' l'audit lo cita riga per riga; qui il tag non e' citato da
        nessuna riga che debba restare leggibile — e un rifugio che non e' piu'
        un rifugio non deve lasciare un tag riservato a meta'.
        """
        with self._write() as db:
            cursor = db.execute(
                "DELETE FROM refuge_registry WHERE tag = ?",
                (tag_key(tag),),
            )
            return cursor.rowcount > 0

    # -- le sospensioni dalla Community (D397) -----------------------------

    def is_suspended(self, user_id: str) -> bool:
        """Se questa persona e' sospesa dalla Community.

        **La domanda che ogni rotta `/community/*` fa prima di rispondere**: e'
        una lettura in piu' per richiesta, ed e' il prezzo di una sospensione
        che vale **subito** invece che alla prossima sessione.
        """
        with self._read() as db:
            return (
                db.execute(
                    "SELECT 1 FROM community_suspensions WHERE user_id = ?", (user_id,)
                ).fetchone()
                is not None
            )

    def suspend_from_community(self, *, user_id: str, reason: str, by: str, now: datetime) -> None:
        """Sospende, o riscrive il motivo di chi e' gia' sospeso.

        **Non cancella il profilo**, ed e' il vincolo che tiene distinti i due
        gesti: uscire dalla Community (R26) toglie tutto, sospendere non toglie
        niente — la carta resta scritta e smette di uscire. Confonderli
        vorrebbe dire che una sospensione revocata restituisce una carta vuota.
        """
        with self._write() as db:
            db.execute(
                "INSERT OR REPLACE INTO community_suspensions "
                "(user_id, reason, suspended_by, suspended_at) VALUES (?, ?, ?, ?)",
                (user_id, reason.strip(), by, now.isoformat()),
            )

    # -- annotazioni delle vie (D891) ----------------------------------------

    def add_route_note(
        self,
        *,
        user_id: str,
        route: str,
        wall: str,
        day: str,
        body: str,
        now: datetime,
        per_day: int,
        keep: int,
    ) -> str:
        """Scrive un'annotazione e pota la via a [keep]. Oltre il tetto
        giornaliero dell'account: `RouteNoteQuotaReached`.

        Tetto e scrittura **nella stessa transazione**, come `report` (Codex
        ciclo 10, L3-7): letti prima, due invii paralleli lo superavano.
        """
        # Giorno di calendario UTC, **mai l'ora** (D896, Codex c16-M1).
        today = now.astimezone(UTC).date().isoformat()
        with self._write() as db:
            db.execute("DELETE FROM route_note_counts WHERE day < ?", (today,))
            row = db.execute(
                "SELECT sent FROM route_note_counts WHERE user_id = ? AND day = ?",
                (user_id, today),
            ).fetchone()
            if row is not None and row["sent"] >= per_day:
                raise RouteNoteQuotaReached(user_id)
            db.execute(
                "INSERT INTO route_note_counts (user_id, day, sent) VALUES (?, ?, 1) "
                "ON CONFLICT (user_id, day) DO UPDATE SET sent = sent + 1",
                (user_id, today),
            )
            note_id = secrets.token_hex(12)
            db.execute(
                "INSERT INTO route_notes (note_id, route, wall, day, body, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (note_id, route, wall, day, body, today),
            )
            old = [
                row["note_id"]
                for row in db.execute(
                    "SELECT note_id FROM route_notes WHERE route = ? AND wall = ? "
                    "ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?",
                    (route, wall, keep),
                ).fetchall()
            ]
            for gone in old:
                # Prima chi le punta contro (FK accese).
                db.execute("DELETE FROM route_note_reports WHERE note_id = ?", (gone,))
                db.execute("DELETE FROM route_notes WHERE note_id = ?", (gone,))
            return note_id

    def route_notes(self, route: str, wall: str) -> list[dict[str, str]]:
        """Le annotazioni di una via, la piu' recente prima."""
        with self._read() as db:
            return [
                {"note_id": row["note_id"], "day": row["day"], "body": row["body"]}
                for row in db.execute(
                    "SELECT note_id, day, body FROM route_notes WHERE route = ? AND wall = ? "
                    "ORDER BY created_at DESC, rowid DESC",
                    (route, wall),
                ).fetchall()
            ]

    def report_route_note(
        self, *, note_id: str, reporter_id: str, now: datetime, quota: tuple[int, datetime]
    ) -> bool:
        """Segnala un'annotazione. Falso se non c'e' o era gia' segnalata da
        costui. Oltre il tetto: `ReportQuotaReached`, contato qui (L3-7)."""
        limit, since = quota
        with self._write() as db:
            sent = db.execute(
                "SELECT COUNT(*) AS quante FROM route_note_reports "
                "WHERE reporter_id = ? AND reported_at >= ?",
                (reporter_id, since.isoformat()),
            ).fetchone()["quante"]
            if sent >= limit:
                raise ReportQuotaReached(reporter_id)
            exists = db.execute(
                "SELECT 1 FROM route_notes WHERE note_id = ?", (note_id,)
            ).fetchone()
            if exists is None:
                return False
            cursor = db.execute(
                "INSERT OR IGNORE INTO route_note_reports (note_id, reporter_id, reported_at) "
                "VALUES (?, ?, ?)",
                (note_id, reporter_id, now.isoformat()),
            )
            return cursor.rowcount > 0

    def reported_route_notes(self) -> list[dict[str, object]]:
        """La coda per il Moderator: le annotazioni segnalate, le piu' segnalate prima."""
        with self._read() as db:
            return [
                {
                    "note_id": row["note_id"],
                    "route": row["route"],
                    "wall": row["wall"],
                    "day": row["day"],
                    "body": row["body"],
                    "reports": int(row["quante"]),
                    "last_at": row["ultima"],
                }
                for row in db.execute(
                    "SELECT n.note_id, n.route, n.wall, n.day, n.body, "
                    "COUNT(*) AS quante, MAX(r.reported_at) AS ultima "
                    "FROM route_note_reports r JOIN route_notes n ON n.note_id = r.note_id "
                    "GROUP BY n.note_id ORDER BY quante DESC, ultima DESC"
                ).fetchall()
            ]

    def delete_route_note(self, note_id: str) -> bool:
        """Toglie un'annotazione (Moderator). Falso se non c'era."""
        with self._write() as db:
            db.execute("DELETE FROM route_note_reports WHERE note_id = ?", (note_id,))
            cursor = db.execute("DELETE FROM route_notes WHERE note_id = ?", (note_id,))
            return cursor.rowcount > 0

    def dismiss_route_note_reports(self, note_id: str) -> int:
        """Svuota la coda di un'annotazione lasciata dov'e'."""
        with self._write() as db:
            return db.execute(
                "DELETE FROM route_note_reports WHERE note_id = ?", (note_id,)
            ).rowcount

    # --- condivisione temporanea di piani e Target --------------------------

    def create_shared_item(
        self,
        *,
        author_id: str,
        kind: str,
        payload_json: str,
        now: datetime,
        ttl: timedelta = SHARED_ITEM_TTL,
        max_active: int = SHARED_ITEMS_MAX_ACTIVE,
    ) -> tuple[str, datetime]:
        """Salva una copia temporanea con codice casuale da 128 bit.

        Pota prima le righe gia' scadute dell'autore, cosi' una scaduta non
        consuma la quota attiva.
        """
        now_iso = now.isoformat()
        expires_at = now + ttl
        with self._write() as db:
            db.execute(
                "DELETE FROM shared_items WHERE author_id = ? AND expires_at <= ?",
                (author_id, now_iso),
            )
            active = db.execute(
                "SELECT COUNT(*) AS n FROM shared_items WHERE author_id = ?",
                (author_id,),
            ).fetchone()["n"]
            if active >= max_active:
                raise ShareQuotaReached(author_id)
            code = secrets.token_urlsafe(16)
            db.execute(
                "INSERT INTO shared_items "
                "(code, kind, payload_json, author_id, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (code, kind, payload_json, author_id, now_iso, expires_at.isoformat()),
            )
            return code, expires_at

    def shared_item(self, code: str, *, now: datetime) -> dict[str, object] | None:
        """Legge una condivisione temporanea se esiste e non e' scaduta.

        **Senza autore**: chi ha il codice legge solo il contenuto condiviso.
        """
        if not SHARED_ITEM_CODE.fullmatch(code):
            return None
        with self._read() as db:
            row = db.execute(
                "SELECT kind, payload_json, expires_at FROM shared_items "
                "WHERE code = ? AND expires_at > ?",
                (code, now.isoformat()),
            ).fetchone()
            if row is None:
                return None
            return {
                "kind": row["kind"],
                "payload": json.loads(row["payload_json"]),
                "expires_at": datetime.fromisoformat(row["expires_at"]),
            }

    def purge_expired_shared_items(self, now: datetime) -> int:
        """Butta le condivisioni temporanee scadute."""
        with self._write() as db:
            return db.execute(
                "DELETE FROM shared_items WHERE expires_at <= ?",
                (now.isoformat(),),
            ).rowcount

    def lift_community_suspension(self, user_id: str) -> bool:
        """Toglie la sospensione. Falso se non c'era."""
        with self._write() as db:
            cursor = db.execute("DELETE FROM community_suspensions WHERE user_id = ?", (user_id,))
            return cursor.rowcount > 0

    def reports_since(self, reporter_id: str, since: datetime) -> int:
        """Quante segnalazioni ha mandato costui da `since` (D408).

        **Il tetto si conta sul server** e non sul device, al contrario di
        quello dei like (D41, R27): li' e' una convenzione dell'interfaccia,
        qui e' cio' che impedisce a una persona sola di riempire la coda di un
        Moderator. Una regola che vive nell'app **non e' una regola**.
        """
        with self._read() as db:
            row = db.execute(
                "SELECT COUNT(*) AS quante FROM community_reports "
                "WHERE reporter_id = ? AND reported_at >= ?",
                (reporter_id, since.isoformat()),
            ).fetchone()
            return int(row["quante"])

    def report(
        self,
        *,
        reporter_id: str,
        subject_id: str,
        what: str,
        reason: str,
        now: datetime,
        quota: tuple[int, datetime] | None = None,
    ) -> bool:
        """Segnala un contenuto. **Falso se era gia' segnalato da costui.**

        Non e' un errore e non solleva: chi preme due volte ha gia' ottenuto
        quel che voleva, e dirgli di no lo manderebbe a cercare cosa ha
        sbagliato. **Ma non conta due volte** — ne' verso il tetto, ne' verso il
        peso della segnalazione in coda.

        `quota` (quante, da quando): il tetto si conta **qui**, nella
        transazione che scrive (Codex ciclo 10, L3-7); letto prima, due
        richieste parallele lo superavano. Oltre: `ReportQuotaReached`.
        """
        with self._write() as db:
            if quota is not None:
                limit, since = quota
                sent = db.execute(
                    "SELECT COUNT(*) AS quante FROM community_reports "
                    "WHERE reporter_id = ? AND reported_at >= ?",
                    (reporter_id, since.isoformat()),
                ).fetchone()["quante"]
                if sent >= limit:
                    raise ReportQuotaReached(reporter_id)
            cursor = db.execute(
                "INSERT OR IGNORE INTO community_reports "
                "(reporter_id, subject_id, what, reason, reported_at) VALUES (?, ?, ?, ?, ?)",
                (reporter_id, subject_id, what, reason, now.isoformat()),
            )
            return cursor.rowcount > 0

    def community_reports(self) -> list[dict[str, object]]:
        """La coda, per un Moderator: **una riga per contenuto segnalato**.

        Aggregata per bersaglio e contenuto, con **quante** persone l'hanno
        segnalato e quando e' arrivata l'ultima: dieci segnalazioni diverse su
        una stessa carta non sono la stessa cosa di una persona che insiste, e
        una coda che non lo dicesse costringerebbe a contarle a occhio.

        **Chi ha segnalato non esce di qui.** Il Moderator lo legge da
        `reporters_of`, che e' una domanda diversa e si fa su una riga sola.
        """
        with self._read() as db:
            return [
                {
                    "subject_id": row["subject_id"],
                    "what": row["what"],
                    "reports": int(row["quante"]),
                    "last_at": row["ultima"],
                }
                for row in db.execute(
                    "SELECT subject_id, what, COUNT(*) AS quante, MAX(reported_at) AS ultima "
                    "FROM community_reports GROUP BY subject_id, what "
                    "ORDER BY quante DESC, ultima DESC"
                ).fetchall()
            ]

    def reporters_of(self, subject_id: str, what: str) -> list[dict[str, str]]:
        """Chi ha segnalato questo contenuto, e con che motivo (D408).

        **Il Moderator lo vede**: serve a pesare la segnalazione — dieci persone
        diverse non sono una che insiste — e a riconoscere chi ne manda a
        raffica. **Non esce mai verso l'app**: nessuna rotta dell'utente
        restituisce questa tabella, e chi e' segnalato non sa da chi.
        """
        with self._read() as db:
            return [
                {
                    "reporter_id": row["reporter_id"],
                    "reason": row["reason"],
                    "reported_at": row["reported_at"],
                }
                for row in db.execute(
                    "SELECT reporter_id, reason, reported_at FROM community_reports "
                    "WHERE subject_id = ? AND what = ? ORDER BY reported_at DESC",
                    (subject_id, what),
                ).fetchall()
            ]

    def clear_reports(self, subject_id: str, what: str) -> int:
        """Svuota la coda per un contenuto: **il Moderator ha deciso**.

        Torna quante ne ha tolte. Si chiama **dopo** aver rimosso o dopo aver
        guardato e lasciato stare: in tutti e due i casi la segnalazione ha
        avuto la sua risposta, e una coda che non si svuota e' una coda che
        nessuno rilegge.
        """
        with self._write() as db:
            cursor = db.execute(
                "DELETE FROM community_reports WHERE subject_id = ? AND what = ?",
                (subject_id, what),
            )
            return cursor.rowcount

    def taken_down(self, user_id: str) -> frozenset[str]:
        """Cosa e' stato tolto dalla carta di questa persona (D407).

        **Un insieme e non due booleani**: chi legge chiede «la foto e' stata
        tolta?», e un insieme vuoto risponde «niente» senza che il chiamante
        debba conoscere i nomi di tutti i contenuti moderabili.
        """
        with self._read() as db:
            rows = db.execute(
                "SELECT what FROM community_takedowns WHERE user_id = ?", (user_id,)
            ).fetchall()
            return frozenset(row["what"] for row in rows)

    def take_down(self, *, user_id: str, what: str, reason: str, by: str, now: datetime) -> None:
        """Toglie la foto o la bio dalla carta, **senza cancellarle** (D407).

        **Il contenuto resta dov'e'.** Cancellarlo sarebbe irreversibile — e
        questa rimozione e' temporanea — ma soprattutto **non funzionerebbe**:
        il device rimanda la sua carta a ogni sincronizzazione, e la prima
        rimetterebbe la foto senza che nessuno se ne accorga.
        """
        with self._write() as db:
            db.execute(
                "INSERT OR REPLACE INTO community_takedowns "
                "(user_id, what, reason, removed_by, removed_at) VALUES (?, ?, ?, ?, ?)",
                (user_id, what, reason.strip(), by, now.isoformat()),
            )

    def restore(self, *, user_id: str, what: str) -> bool:
        """Rimette quel che era stato tolto. Falso se non era stato tolto."""
        with self._write() as db:
            cursor = db.execute(
                "DELETE FROM community_takedowns WHERE user_id = ? AND what = ?",
                (user_id, what),
            )
            return cursor.rowcount > 0

    def community_takedowns(self) -> list[dict[str, str]]:
        """Cosa e' stato tolto, per chi puo' rimettere.

        **E' l'elenco da cui si revoca**, come `GET /suspensions` (D397a): senza,
        una rimozione dimenticata sarebbe perpetua — cioe' definitiva, che e'
        precisamente quel che questa tabella non vuole essere.
        """
        with self._read() as db:
            return [
                {
                    "user_id": row["user_id"],
                    "what": row["what"],
                    "reason": row["reason"],
                    "removed_by": row["removed_by"],
                    "removed_at": row["removed_at"],
                }
                for row in db.execute(
                    "SELECT user_id, what, reason, removed_by, removed_at "
                    "FROM community_takedowns ORDER BY removed_at DESC"
                ).fetchall()
            ]

    def community_suspensions(self) -> list[dict[str, str]]:
        """Chi e' sospeso, per chi puo' sospendere."""
        with self._read() as db:
            return [
                {
                    "user_id": row["user_id"],
                    "reason": row["reason"],
                    "suspended_by": row["suspended_by"],
                    "suspended_at": row["suspended_at"],
                }
                for row in db.execute(
                    "SELECT * FROM community_suspensions ORDER BY suspended_at DESC"
                )
            ]

    # -- il listino e le discipline (D404) ---------------------------------
    #
    # **Righe, non oggetti.** `Package` sta in `catalogs.py` e `Discipline` in
    # `disciplines.py`, che importano `Store` per il tipo: costruirli qui
    # chiuderebbe il cerchio. Lo `Store` porta dizionari, e a dargli un nome
    # sono i moduli che quei nomi li hanno gia'.

    def catalog_packages(self) -> list[dict[str, object]]:
        """Il listino intero, come righe."""
        with self._read() as db:
            return [
                {
                    "zone": row["zone"],
                    "kind": row["kind"],
                    # Vuoto e' `NULL` **rientrando**: in SQLite due `NULL` non
                    # sono uguali, quindi la chiave primaria non li terrebbe
                    # distinti — si normalizza scrivendo e si disfa qui.
                    "detail": row["detail"] or None,
                    "version": row["version"],
                    "url": row["url"],
                    "sha256": row["sha256"],
                    "bytes": row["bytes"],
                }
                for row in db.execute("SELECT * FROM catalog_packages")
            ]

    def catalog_is_empty(self) -> bool:
        with self._read() as db:
            return db.execute("SELECT 1 FROM catalog_packages LIMIT 1").fetchone() is None

    def publish_package(self, package: dict[str, object], *, by: str | None, now: datetime) -> None:
        """Pubblica (o ripubblica) una voce del listino.

        **A parita' di chiave l'ultima vince**, come nel listino dell'ambiente:
        chi corregge una voce la riscrive senza dover togliere quella vecchia.
        """
        with self._write() as db:
            db.execute(
                "INSERT OR REPLACE INTO catalog_packages "
                "(zone, kind, detail, version, url, sha256, bytes, published_by, published_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    package["zone"],
                    package["kind"],
                    package.get("detail") or "",
                    package["version"],
                    package["url"],
                    str(package["sha256"]).lower(),
                    package.get("bytes"),
                    by,
                    now.isoformat(),
                ),
            )

    def withdraw_package(self, *, zone: str, kind: str, detail: str | None) -> bool:
        """Ritira una voce dal listino. Falso se non c'era.

        **Si cancella, al contrario di una disciplina**: un pacchetto ritirato
        non ha nessuno stato da annunciare — chi ce l'ha se lo tiene, e chi non
        ce l'ha non deve vederlo. Una disciplina invece si spegne (D383),
        perche' l'indice **e' l'elenco intero** e il device deve sapere che e'
        stata ritirata.
        """
        with self._write() as db:
            cursor = db.execute(
                "DELETE FROM catalog_packages WHERE zone = ? AND kind = ? AND detail = ?",
                (zone, kind, detail or ""),
            )
            return cursor.rowcount > 0

    def seed_catalog(self, packages: list[dict[str, object]], now: datetime) -> int:
        """Il seme del listino, **solo a tabella vuota** (D403)."""
        if not packages or not self.catalog_is_empty():
            return 0
        for package in packages:
            self.publish_package(package, by=None, now=now)
        return len(packages)

    # --- vie nuove da Camptocamp (D918) -------------------------------------

    def add_c2c_candidates(self, rows: list[dict[str, object]], *, now: datetime) -> int:
        """Aggiunge le vie viste; una gia' vista resta com'era (scartata non torna)."""
        with self._write() as db:
            before = db.total_changes
            db.executemany(
                "INSERT OR IGNORE INTO c2c_candidates "
                "(c2c_id, zone, discipline, title, route_type, state, reason, found_at, "
                "match_kind, match_route_id, match_label) "
                "VALUES (:c2c_id, :zone, :discipline, :title, :route_type, :state, :reason, "
                ":found_at, :match_kind, :match_route_id, :match_label)",
                [
                    {
                        "match_kind": None,
                        "match_route_id": None,
                        "match_label": None,
                        **r,
                        "found_at": now.isoformat(),
                    }
                    for r in rows
                ],
            )
            return db.total_changes - before

    def c2c_candidates(self, state: str | None = None) -> list[dict[str, object]]:
        with self._read() as db:
            sql = "SELECT * FROM c2c_candidates"
            args: tuple[object, ...] = ()
            if state is not None:
                sql += " WHERE state = ?"
                args = (state,)
            return [dict(r) for r in db.execute(sql + " ORDER BY zone, discipline, title", args)]

    def known_c2c_candidate_ids(self) -> set[str]:
        with self._read() as db:
            return {r[0] for r in db.execute("SELECT c2c_id FROM c2c_candidates")}

    def decide_c2c(
        self, ids: list[str], *, state: str, by: str, now: datetime, commit: str | None = None
    ) -> int:
        """Solo da `new`: la `WHERE` lo garantisce anche con due operatori insieme (D368)."""
        with self._write() as db:
            before = db.total_changes
            db.executemany(
                "UPDATE c2c_candidates SET state = ?, decided_at = ?, decided_by = ?, commit_sha = ? "
                "WHERE c2c_id = ? AND state = 'new'",
                [(state, now.isoformat(), by, commit, i) for i in ids],
            )
            return db.total_changes - before

    def start_c2c_scan(self, *, now: datetime) -> int:
        with self._write() as db:
            cur = db.execute("INSERT INTO c2c_scans (started_at) VALUES (?)", (now.isoformat(),))
            return int(cur.lastrowid)

    def finish_c2c_scan(self, scan_id: int, *, now: datetime, outcome: dict[str, object]) -> None:
        with self._write() as db:
            db.execute(
                "UPDATE c2c_scans SET finished_at = ?, outcome = ? WHERE id = ?",
                (now.isoformat(), json.dumps(outcome, ensure_ascii=False), scan_id),
            )

    def last_c2c_scan(self) -> dict[str, object] | None:
        with self._read() as db:
            row = db.execute("SELECT * FROM c2c_scans ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            return None
        out = dict(row)
        out["outcome"] = json.loads(row["outcome"]) if row["outcome"] else None
        return out

    def registered_disciplines(self) -> list[dict[str, object]]:
        """Il registro intero, **spente comprese** (D383)."""
        with self._read() as db:
            return [
                {
                    "id": row["id"],
                    "name": row["name"],
                    "colour": row["colour"],
                    "icon": row["icon"],
                    "enabled": bool(row["enabled"]),
                    "position": row["position"],
                }
                for row in db.execute("SELECT * FROM registered_disciplines")
            ]

    # -- le vetrine (D440, attua D412) --------------------------------------

    def screen_switches(self) -> dict[str, dict[str, object]]:
        """Lo stato scritto di ogni vetrina **che ha una riga** (D586).

        Una vetrina assente dal risultato e' accesa: chi legge non deve
        confondere « mai toccata » con « spenta ».
        """
        with self._read() as db:
            rows = db.execute(
                "SELECT kind, enabled, reason, changed_by, changed_at FROM screen_switches"
            ).fetchall()
        return {str(row["kind"]): {**dict(row), "enabled": bool(row["enabled"])} for row in rows}

    def platform_parameters(self) -> dict[str, dict[str, object]]:
        """I parametri **che la console ha scritto** (D614). Assente = seme."""
        with self._read() as db:
            rows = db.execute("SELECT * FROM platform_parameters").fetchall()
        return {str(row["key"]): dict(row) for row in rows}

    def account_plan(self, user_id: str) -> plans.AccountPlan:
        """Il piano di [user_id]; senza riga, o illeggibile, Base (D745b)."""
        with self._read() as db:
            row = db.execute(
                "SELECT plan, expires_at, verified_at FROM account_plans WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return plans.BASE
        try:
            plan = plans.Plan(row["plan"])
        except ValueError:
            # Un piano che questa versione non conosce non sblocca niente.
            return plans.BASE
        expires = row["expires_at"]
        return plans.AccountPlan(
            plan=plan,
            expires_at=None if expires is None else datetime.fromisoformat(expires),
            verified_at=datetime.fromisoformat(row["verified_at"]),
        )

    def pro_accounts(self, now: datetime) -> list[dict[str, str]]:
        """Gli account Pro o in Prova **ancora validi** (D879b), per la console.

        Valido come lo legge il server (D745e): scadenza futura; un piano che
        questa versione non conosce non conta, come in [account_plan].
        """
        with self._read() as db:
            rows = db.execute(
                "SELECT u.user_tag, u.email, p.plan, p.expires_at, p.store "
                "FROM account_plans p JOIN users u ON u.user_id = p.user_id"
            ).fetchall()
        found: list[dict[str, str]] = []
        for row in rows:
            try:
                plan = plans.Plan(row["plan"])
            except ValueError:
                continue
            expires = row["expires_at"]
            account = plans.AccountPlan(
                plan=plan,
                expires_at=None if expires is None else datetime.fromisoformat(expires),
                verified_at=None,
            )
            if account.effective(now) is plans.Plan.BASE:
                continue
            found.append(
                {
                    "user_tag": row["user_tag"],
                    "email": row["email"],
                    "plan": plan.value,
                    "expires_at": expires,
                    "store": row["store"],
                }
            )
        return sorted(found, key=lambda each: each["expires_at"])

    def save_account_plan(
        self,
        user_id: str,
        *,
        plan: plans.Plan,
        expires_at: datetime | None,
        store: plans.Store,
        now: datetime,
        transaction_id: str | None = None,
    ) -> None:
        """Scrive il verdetto di una ricevuta verificata, sopra il precedente.

        Con [transaction_id] l'acquisto si lega a [user_id] nella stessa
        transazione: gia' di un altro account e' `ReceiptClaimed` (D898).
        """
        with self._write() as db:
            if transaction_id is not None:
                claim = hashlib.sha256(f"{store.value}:{transaction_id}".encode()).hexdigest()
                db.execute(
                    "INSERT OR IGNORE INTO receipt_claims (claim, user_id) VALUES (?, ?)",
                    (claim, user_id),
                )
                owner = db.execute(
                    "SELECT user_id FROM receipt_claims WHERE claim = ?", (claim,)
                ).fetchone()
                if owner["user_id"] != user_id:
                    raise ReceiptClaimed(user_id)
            db.execute(
                "INSERT INTO account_plans (user_id, plan, expires_at, verified_at, store) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET "
                "plan = excluded.plan, expires_at = excluded.expires_at, "
                "verified_at = excluded.verified_at, store = excluded.store",
                (
                    user_id,
                    plan.value,
                    None if expires_at is None else expires_at.isoformat(),
                    now.isoformat(),
                    store.value,
                ),
            )

    def plan_source(self, user_id: str) -> str | None:
        """Chi ha scritto il piano di [user_id]: lo store o la console (D884)."""
        with self._read() as db:
            row = db.execute(
                "SELECT store FROM account_plans WHERE user_id = ?", (user_id,)
            ).fetchone()
        return None if row is None else str(row["store"])

    def grant_console_pro(self, user_id: str, *, expires_at: datetime, now: datetime) -> None:
        """Pro dato dalla console (D884), sopra un Base o un altro Pro della
        console. **Un Pro pagato non arriva qui**: lo ferma la rotta."""
        with self._write() as db:
            db.execute(
                "INSERT INTO account_plans (user_id, plan, expires_at, verified_at, store) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET "
                "plan = excluded.plan, expires_at = excluded.expires_at, "
                "verified_at = excluded.verified_at, store = excluded.store",
                (
                    user_id,
                    plans.Plan.PRO.value,
                    expires_at.isoformat(),
                    now.isoformat(),
                    plans.CONSOLE_SOURCE,
                ),
            )

    def revoke_console_pro(self, user_id: str) -> bool:
        """Rimette Base chi era Pro **dalla console** (D884). `False` se il
        piano non era della console: quello dello store non si tocca."""
        with self._write() as db:
            gone = db.execute(
                "DELETE FROM account_plans WHERE user_id = ? AND store = ?",
                (user_id, plans.CONSOLE_SOURCE),
            ).rowcount
        return gone > 0

    def platform_parameter(self, key: str) -> int | None:
        """Il valore scritto dalla console, o `None` se vale ancora il seme."""
        with self._read() as db:
            row = db.execute(
                "SELECT value FROM platform_parameters WHERE key = ?", (key,)
            ).fetchone()
        return None if row is None else int(row["value"])

    def set_platform_parameter(
        self, key: str, *, value: int, reason: str, by: str, now: datetime
    ) -> None:
        """Scrive un parametro. L'ultima scrittura vince."""
        with self._write() as db:
            db.execute(
                "INSERT OR REPLACE INTO platform_parameters "
                "(key, value, reason, changed_by, changed_at) VALUES (?, ?, ?, ?, ?)",
                (key, value, reason, by, now.isoformat()),
            )

    def set_screen_switch(
        self, kind: str, *, enabled: bool, reason: str, by: str, now: datetime
    ) -> None:
        """Accende o spegne una vetrina. A parita' di `kind` l'ultima vince."""
        with self._write() as db:
            db.execute(
                "INSERT OR REPLACE INTO screen_switches "
                "(kind, enabled, reason, changed_by, changed_at) VALUES (?, ?, ?, ?, ?)",
                (kind, 1 if enabled else 0, reason, by, now.isoformat()),
            )

    def showcase_categories(
        self, *, kind: str | None = None, only_enabled: bool = False
    ) -> list[dict[str, object]]:
        """Le pastiglie di una vetrina, o di tutte.

        **`only_enabled` e' per il device, non per la console**: l'app riceve
        l'elenco intero e spegne per differenza (D404), ma chi pubblica deve
        vedere anche cio' che ha spento — o non potrebbe riaccenderlo.
        """
        where, args = [], []
        if kind is not None:
            where.append("kind = ?")
            args.append(kind)
        if only_enabled:
            where.append("enabled = 1")
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        with self._read() as db:
            rows = db.execute(
                "SELECT id, kind, label, logo, enabled, position, published_by, published_at, "
                f"company_tag FROM showcase_categories{clause} ORDER BY kind, position, label",
                args,
            ).fetchall()
        return [dict(row) for row in rows]

    def publish_showcase_category(
        self, category: dict[str, object], *, by: str | None, now: datetime
    ) -> None:
        """Pubblica (o riscrive) una pastiglia. A parita' di id l'ultima vince.

        **Il proprietario resta** (D832f): riscriverla dalla console non la
        toglie all'azienda che l'ha creata. Spenta da qui, l'azienda non la
        riaccende (D832c).
        """
        enabled = bool(category.get("enabled", True))
        with self._write() as db:
            owner = db.execute(
                "SELECT company_tag, kind FROM showcase_categories WHERE id = ?",
                (category["id"],),
            ).fetchone()
            self._off_items_leaving(db, owner, category)
            db.execute(
                "INSERT OR REPLACE INTO showcase_categories "
                "(id, kind, label, logo, enabled, position, published_by, published_at, "
                " company_tag, admin_off) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    category["id"],
                    category["kind"],
                    category["label"],
                    category.get("logo"),
                    1 if enabled else 0,
                    category.get("position", 0),
                    by,
                    now.isoformat(),
                    owner["company_tag"] if owner is not None else None,
                    0 if enabled else 1,
                ),
            )

    @staticmethod
    def _off_items_leaving(
        db: sqlite3.Connection, owner: sqlite3.Row | None, category: dict[str, object]
    ) -> None:
        """Una pastiglia che cambia vetrina **spegne le sue voci** (c16-L5,
        D440a): sono dell'altra vetrina, e nell'indice resterebbero in una
        pastiglia che non le filtra piu'; ogni ritocco sarebbe `no_category`."""
        if owner is not None and owner["kind"] != category["kind"]:
            db.execute(
                "UPDATE showcase_items SET enabled = 0 WHERE category_id = ?",
                (category["id"],),
            )

    def withdraw_showcase_category(self, category_id: str) -> bool:
        """**Spegne una pastiglia e con lei le sue voci** (D440a).

        Il vincolo e' quello di D383 — l'indice e' l'elenco intero, e quel che
        non si annuncia piu' si spegne per differenza — con un seguito che qui
        e' obbligato: **spegnere il contenitore spegne il contenuto**, o
        resterebbero oggetti in una vetrina senza la pastiglia che li filtra,
        cioe' righe che nessun filtro raggiunge piu'.
        """
        with self._write() as db:
            changed = db.execute(
                "UPDATE showcase_categories SET enabled = 0, admin_off = 1 "
                "WHERE id = ? AND enabled = 1",
                (category_id,),
            ).rowcount
            if changed:
                db.execute(
                    "UPDATE showcase_items SET enabled = 0 WHERE category_id = ?",
                    (category_id,),
                )
        return changed > 0

    def showcase_items(
        self,
        *,
        kind: str | None = None,
        category_id: str | None = None,
        only_enabled: bool = False,
    ) -> list[dict[str, object]]:
        """Quel che una vetrina espone.

        **I luoghi tornano come lista**, spacchettati qui: sul filo sono una
        stringa separata da `;` (D300), e chi legge non deve saperlo.
        """
        where, args = [], []
        if kind is not None:
            where.append("kind = ?")
            args.append(kind)
        if category_id is not None:
            where.append("category_id = ?")
            args.append(category_id)
        if only_enabled:
            where.append("enabled = 1")
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        with self._read() as db:
            rows = db.execute(
                f"SELECT * FROM showcase_items{clause} ORDER BY kind, position, title", args
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            places = str(item.pop("places") or "")
            item["places"] = [p for p in places.split(";") if p]
            out.append(item)
        return out

    def publish_showcase_item(
        self, item: dict[str, object], *, by: str | None, now: datetime
    ) -> None:
        """Pubblica (o riscrive) una voce.

        **Il proprietario resta** (D832f) se la riga non ne porta uno: la
        console non lo manda, e riscrivere toglierebbe la voce all'azienda.
        """
        places = item.get("places") or ()
        enabled = bool(item.get("enabled", True))
        with self._write() as db:
            if item.get("company_tag") is None:
                owner = db.execute(
                    "SELECT company_tag FROM showcase_items WHERE id = ?", (item["id"],)
                ).fetchone()
                if owner is not None and owner["company_tag"] is not None:
                    item = {**item, "company_tag": owner["company_tag"]}
            db.execute(
                "INSERT OR REPLACE INTO showcase_items "
                "(id, kind, category_id, title, link, subtitle, description, image, "
                " company_tag, author, "
                " year, published_on, price, seats, taken_seats, starts_at, ends_at, places, "
                " enabled, position, published_by, published_at, admin_off) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    item["id"],
                    item["kind"],
                    item["category_id"],
                    item["title"],
                    item["link"],
                    item.get("subtitle"),
                    item.get("description"),
                    item.get("image"),
                    item.get("company_tag"),
                    item.get("author"),
                    item.get("year"),
                    item.get("published_on"),
                    item.get("price"),
                    item.get("seats"),
                    item.get("taken_seats"),
                    item.get("starts_at"),
                    item.get("ends_at"),
                    ";".join(places),
                    1 if enabled else 0,
                    item.get("position", 0),
                    by,
                    now.isoformat(),
                    0 if enabled else 1,
                ),
            )

    # -- quel che un'azienda pubblica dall'app (D832) -------------------------
    #
    # **Un'azienda tocca solo le righe col suo tag** (D832f): ogni metodo
    # legge il proprietario e scrive **nella stessa transazione**, o fra il
    # controllo e la scrittura un'altra richiesta potrebbe cambiare di chi e'.

    def showcase_item(self, item_id: str) -> dict[str, object] | None:
        """Una voce, accesa o spenta, o `None`."""
        with self._read() as db:
            row = db.execute("SELECT * FROM showcase_items WHERE id = ?", (item_id,)).fetchone()
        return dict(row) if row is not None else None

    def company_showcase(self, tag: str) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        """Pastiglie e voci di [tag], **spente comprese**: chi pubblica deve
        vedere anche cio' che ha ritirato, o non potrebbe ripubblicarlo."""
        clean = tag_key(tag)
        categories = [row for row in self.showcase_categories() if row["company_tag"] == clean]
        items = [row for row in self.showcase_items() if row["company_tag"] == clean]
        return categories, items

    def company_publish_category(
        self, tag: str, category: dict[str, object], *, by: str | None, now: datetime
    ) -> str:
        """Pubblica (o riscrive, o riaccende) una pastiglia di [tag].

        `ok`; `taken` se l'id e' gia' di qualcun altro, Admin compreso — **si
        rifiuta, non si sovrascrive**; `withdrawn` se l'ha spenta l'Admin.
        """
        clean = tag_key(tag)
        with self._write() as db:
            owner = db.execute(
                "SELECT company_tag, admin_off, kind FROM showcase_categories WHERE id = ?",
                (category["id"],),
            ).fetchone()
            if owner is not None and owner["company_tag"] != clean:
                return "taken"
            if owner is not None and owner["admin_off"]:
                return "withdrawn"
            self._off_items_leaving(db, owner, category)
            db.execute(
                "INSERT OR REPLACE INTO showcase_categories "
                "(id, kind, label, logo, enabled, position, published_by, published_at, "
                " company_tag, admin_off) VALUES (?, ?, ?, NULL, 1, ?, ?, ?, ?, 0)",
                (
                    category["id"],
                    category["kind"],
                    category["label"],
                    category.get("position", 0),
                    by,
                    now.isoformat(),
                    clean,
                ),
            )
        return "ok"

    def company_publish_item(
        self, tag: str, item: dict[str, object], *, by: str | None, now: datetime
    ) -> str:
        """Pubblica (o riscrive, o riaccende) una voce di [tag].

        `ok`; `taken` se l'id e' di qualcun altro; `withdrawn` se l'ha spenta
        l'Admin; `no_category` se la pastiglia non c'e', e' spenta, e' di
        un'altra vetrina o di un'altra azienda.
        """
        clean = tag_key(tag)
        with self._write() as db:
            refusal = self._company_item_refusal(db, clean, item)
            if refusal is not None:
                return refusal
            places = item.get("places") or ()
            db.execute(
                "INSERT OR REPLACE INTO showcase_items "
                "(id, kind, category_id, title, link, subtitle, description, image, "
                " image_sha256, company_tag, author, year, published_on, price, seats, "
                " taken_seats, starts_at, ends_at, places, enabled, position, published_by, "
                " published_at, admin_off) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 0)",
                (
                    item["id"],
                    item["kind"],
                    item["category_id"],
                    item["title"],
                    item["link"],
                    item.get("subtitle"),
                    item.get("description"),
                    item.get("image"),
                    item.get("image_sha256"),
                    clean,
                    item.get("author"),
                    item.get("year"),
                    item.get("published_on"),
                    item.get("price"),
                    item.get("seats"),
                    item.get("taken_seats"),
                    item.get("starts_at"),
                    item.get("ends_at"),
                    ";".join(places),
                    item.get("position", 0),
                    by,
                    now.isoformat(),
                ),
            )
        return "ok"

    def company_item_refusal(self, tag: str, item: dict[str, object]) -> str | None:
        """Perche' [company_publish_item] rifiuterebbe [item], o `None`.

        Si chiede **prima di scrivere i byte dell'immagine**: un rifiuto dopo
        lascerebbe sul disco un file che nessuna voce nomina. La scrittura
        rifa' lo stesso controllo nella sua transazione.
        """
        with self._read() as db:
            return self._company_item_refusal(db, tag_key(tag), item)

    @staticmethod
    def _company_item_refusal(
        db: sqlite3.Connection, clean: str, item: dict[str, object]
    ) -> str | None:
        owner = db.execute(
            "SELECT company_tag, admin_off FROM showcase_items WHERE id = ?", (item["id"],)
        ).fetchone()
        if owner is not None and owner["company_tag"] != clean:
            return "taken"
        if owner is not None and owner["admin_off"]:
            return "withdrawn"
        category = db.execute(
            "SELECT kind, enabled, company_tag FROM showcase_categories WHERE id = ?",
            (item["category_id"],),
        ).fetchone()
        if (
            category is None
            or not category["enabled"]
            or category["kind"] != item["kind"]
            or category["company_tag"] not in (None, clean)
        ):
            return "no_category"
        return None

    def company_withdraw_category(self, tag: str, category_id: str) -> bool:
        """Spegne una pastiglia di [tag] e **tutte** le sue voci (D440a), anche
        una messa dall'Admin: accesa, starebbe nell'indice pubblico dentro una
        pastiglia spenta. Falso se non e' sua, o non c'e'."""
        clean = tag_key(tag)
        with self._write() as db:
            mine = db.execute(
                "SELECT 1 FROM showcase_categories WHERE id = ? AND company_tag = ?",
                (category_id, clean),
            ).fetchone()
            if mine is None:
                return False
            db.execute("UPDATE showcase_categories SET enabled = 0 WHERE id = ?", (category_id,))
            db.execute(
                "UPDATE showcase_items SET enabled = 0 WHERE category_id = ?", (category_id,)
            )
        return True

    def company_withdraw_item(self, tag: str, item_id: str) -> bool:
        """Spegne una voce di [tag]. Falso se non e' sua, o non c'e'."""
        clean = tag_key(tag)
        with self._write() as db:
            changed = db.execute(
                "UPDATE showcase_items SET enabled = 0 WHERE id = ? AND company_tag = ?",
                (item_id, clean),
            ).rowcount
        return changed > 0

    def withdraw_showcase_item(self, item_id: str) -> bool:
        """**Spegne una voce**, non la cancella (D383). Falso se era gia' spenta."""
        with self._write() as db:
            changed = db.execute(
                "UPDATE showcase_items SET enabled = 0, admin_off = 1 WHERE id = ? AND enabled = 1",
                (item_id,),
            ).rowcount
        return changed > 0

    def disciplines_are_empty(self) -> bool:
        with self._read() as db:
            return db.execute("SELECT 1 FROM registered_disciplines LIMIT 1").fetchone() is None

    def register_discipline(
        self, discipline: dict[str, object], *, by: str | None, now: datetime
    ) -> None:
        with self._write() as db:
            db.execute(
                "INSERT OR REPLACE INTO registered_disciplines "
                "(id, name, colour, icon, enabled, position, registered_by, registered_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    discipline["id"],
                    discipline["name"],
                    discipline["colour"],
                    discipline["icon"],
                    1 if discipline.get("enabled", True) else 0,
                    discipline.get("position", 0),
                    by,
                    now.isoformat(),
                ),
            )

    def withdraw_discipline(self, discipline_id: str) -> bool:
        """**Spegne**, non cancella (D383). Falso se non c'era o era gia' spenta.

        Il vincolo e' quello di D383: l'indice **e' l'elenco intero**, e quel
        che il server non annuncia piu' si spegne sul device per differenza. Una
        riga cancellata sparirebbe dall'indice, e i telefoni che quella
        disciplina ce l'hanno non saprebbero mai che e' stata ritirata.
        """
        with self._write() as db:
            cursor = db.execute(
                "UPDATE registered_disciplines SET enabled = 0 WHERE id = ? AND enabled = 1",
                (discipline_id,),
            )
            return cursor.rowcount > 0

    def seed_disciplines(self, entries: list[dict[str, object]], now: datetime) -> int:
        """Il seme del registro, **solo a tabella vuota** (D403)."""
        if not entries or not self.disciplines_are_empty():
            return 0
        for entry in entries:
            self.register_discipline(entry, by=None, now=now)
        return len(entries)

    def discipline_fields(self, discipline_id: str) -> dict[str, object] | None:
        """I campi di una disciplina, o `None` se non ne dichiara."""
        with self._read() as db:
            row = db.execute(
                "SELECT * FROM discipline_fields WHERE id = ?", (discipline_id,)
            ).fetchone()
        if row is None:
            return None
        return {
            "id": row["id"],
            "route_fields": tuple(n for n in row["route_fields"].split(";") if n),
            "activity_fields": tuple(n for n in row["activity_fields"].split(";") if n),
            "skill_fields": tuple(n for n in row["skill_fields"].split(";") if n),
            "estimate": json.loads(row["estimate"]) if row["estimate"] else None,
        }

    def discipline_fields_are_empty(self) -> bool:
        with self._read() as db:
            return db.execute("SELECT 1 FROM discipline_fields LIMIT 1").fetchone() is None

    def set_discipline_fields(self, fields: dict[str, object], now: datetime) -> None:
        with self._write() as db:
            db.execute(
                "INSERT OR REPLACE INTO discipline_fields "
                "(id, route_fields, activity_fields, skill_fields, estimate, registered_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    fields["id"],
                    ";".join(fields.get("route_fields") or ()),
                    ";".join(fields.get("activity_fields") or ()),
                    ";".join(fields.get("skill_fields") or ()),
                    json.dumps(fields["estimate"]) if fields.get("estimate") else None,
                    now.isoformat(),
                ),
            )

    def seed_discipline_fields(self, entries: list[dict[str, object]], now: datetime) -> int:
        """Il seme dei campi, **solo a tabella vuota** (D403)."""
        if not entries or not self.discipline_fields_are_empty():
            return 0
        for entry in entries:
            self.set_discipline_fields(entry, now)
        return len(entries)

    def seed_refuge_registry(self, seed: dict[str, str], now: datetime) -> int:
        """Scrive il seme **solo se la tabella e' vuota**, e torna quante righe.

        **La condizione e' la decisione** (D403): «a ogni avvio» rimetterebbe in
        piedi i rifugi tolti dalla console, e una revoca che si annulla da sola
        al riavvio e' peggio di non avere la revoca — l'Admin nel frattempo ha
        creduto di averla fatta.

        `verified_by` resta `NULL`: **nessun operatore li ha verificati**, li ha
        scritti chi ha configurato il server, e attribuirli a qualcuno sarebbe
        una firma inventata.
        """
        if not seed or not self.refuge_registry_is_empty():
            return 0
        with self._write() as db:
            db.executemany(
                "INSERT OR IGNORE INTO refuge_registry "
                "(tag, email, verified_by, verified_at) VALUES (?, ?, NULL, ?)",
                [
                    (tag_key(tag), email.strip().lower(), now.isoformat())
                    for tag, email in seed.items()
                ],
            )
        return len(seed)

    def create_first_operator(
        self, *, operator_id: str, email: str, role: AdminRole, now: datetime
    ) -> Operator | None:
        """Insedia se **nessun Admin e' in servizio**, o torna `None` (R105).

        Controllo e scrittura nella stessa `BEGIN IMMEDIATE`: due insediamenti
        lanciati insieme non creano due Admin senza quattro occhi (S6). I
        revocati non contano — restano in tabella per sempre (D401) e
        contarli chiudeva per sempre la via della macchina.
        """
        with self._write() as db:
            if db.execute(
                "SELECT 1 FROM operators WHERE role = ? AND revoked_at IS NULL LIMIT 1",
                (AdminRole.admin.value,),
            ).fetchone():
                return None
            db.execute(
                "INSERT INTO operators (operator_id, email, role, created_at) VALUES (?, ?, ?, ?)",
                (operator_id, email, role.value, now.isoformat()),
            )
        return Operator(operator_id=operator_id, role=role, created_at=now)

    def any_operator(self) -> bool:
        """C'e' gia' qualcuno con le chiavi?

        La domanda che rende l'insediamento un gesto solo (S3): serve a
        `install_first_operator` per rifiutare il secondo.
        """
        with self._read() as db:
            return db.execute("SELECT 1 FROM operators LIMIT 1").fetchone() is not None

    def create_admin_link(
        self, *, token_hash: str, email: str, now: datetime, expires_at: datetime
    ) -> None:
        with self._write() as db:
            db.execute(
                "INSERT INTO admin_links (token_hash, email, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (token_hash, email, now.isoformat(), expires_at.isoformat()),
            )

    def redeem_admin_link(self, token_hash: str, now: datetime) -> str | None:
        """Consuma il link e restituisce l'email, o None se non vale piu'.

        Si cancella **sempre**, anche scaduto: un gettone presentato ha finito
        il suo mestiere in ogni caso, e lasciarlo li' darebbe a chi ci riprova
        un secondo tentativo che non gli spetta.
        """
        with self._write() as db:
            row = db.execute(
                "SELECT email, expires_at FROM admin_links WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            db.execute("DELETE FROM admin_links WHERE token_hash = ?", (token_hash,))
            if datetime.fromisoformat(row["expires_at"]) <= now:
                return None
            return row["email"]

    def peek_admin_link(self, token_hash: str, now: datetime) -> str | None:
        """Legge l'email del link **senza consumarlo**.

        Esiste per l'unico passo che ha bisogno del nome e non del permesso: le
        opzioni di registrazione di una passkey, che stanno fra due chiamate
        (`/enrolment`, poi `/enrolment/credential`). Bruciare il link alla
        prima lascerebbe chi ha appena toccato la chiave senza primo fattore
        per la seconda.

        **Scaduto vale None e la riga resta**: qui non si consuma niente, e
        cancellarla sarebbe consumare col nome di guardare. A cancellarla e'
        `redeem_admin_link`, che e' il passo dove il link ha finito il suo
        mestiere.
        """
        with self._read() as db:
            row = db.execute(
                "SELECT email, expires_at FROM admin_links WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        if datetime.fromisoformat(row["expires_at"]) <= now:
            return None
        return row["email"]

    def purge_admin_links(self, now: datetime) -> int:
        """Butta i link della console scaduti e mai riscattati (ADR 0002).

        Restano finche' contano per il tetto di `admin_links_since`: toglierli
        prima della finestra allargherebbe il tetto a chi li chiede.
        """
        with self._write() as db:
            return db.execute(
                "DELETE FROM admin_links WHERE expires_at <= ? AND created_at <= ?",
                (now.isoformat(), (now - ADMIN_LINK_KEEP).isoformat()),
            ).rowcount

    def admin_links_since(self, email: str, since: datetime) -> int:
        """Quanti ne sono stati chiesti di recente per questo indirizzo.

        Protegge **la posta di un operatore**, non il server: chi non e'
        operatore non lascia righe qui, quindi non ha niente da contare
        (`admin_auth.request_link`).
        """
        with self._read() as db:
            row = db.execute(
                "SELECT COUNT(*) AS n FROM admin_links WHERE email = ? AND created_at > ?",
                (email, since.isoformat()),
            ).fetchone()
        return row["n"]

    def create_operator_session(
        self, *, token_hash: str, operator_id: str, now: datetime, expires_at: datetime
    ) -> None:
        with self._write() as db:
            db.execute(
                "INSERT INTO operator_sessions (token_hash, operator_id, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (token_hash, operator_id, now.isoformat(), expires_at.isoformat()),
            )

    def operator_session(self, token_hash: str, now: datetime) -> Operator | None:
        """Chi sta usando la console, se la sessione e' ancora buona.

        La scadenza si controlla qui e non a fianco, come per l'app: una
        sessione scaduta che risponde comunque e' una sessione che non scade —
        e questa, in trenta minuti, vale la piattaforma (R17).
        """
        with self._read() as db:
            row = db.execute(
                "SELECT operator_id, expires_at FROM operator_sessions WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None or datetime.fromisoformat(row["expires_at"]) <= now:
            return None
        return self.operator_by_id(row["operator_id"])

    def revoke_operator_session(self, token_hash: str) -> None:
        with self._write() as db:
            db.execute("DELETE FROM operator_sessions WHERE token_hash = ?", (token_hash,))

    # --- console: quattro occhi (D368) ------------------------------------

    def create_proposal(
        self,
        *,
        proposal_id: str,
        power: Power,
        subject_id: str,
        reason: str,
        proposed_by: str,
        now: datetime,
        expires_at: datetime,
        action: str | None = None,
    ) -> Proposal:
        with self._write() as db:
            db.execute(
                "INSERT INTO proposals (proposal_id, power, subject_id, reason, action, "
                "proposed_by, proposed_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    proposal_id,
                    power.value,
                    subject_id,
                    reason,
                    action,
                    proposed_by,
                    now.isoformat(),
                    expires_at.isoformat(),
                ),
            )
        return Proposal(
            proposal_id=proposal_id,
            power=power,
            subject_id=subject_id,
            reason=reason,
            action=action,
            proposed_by=proposed_by,
            proposed_at=now,
            expires_at=expires_at,
            approved_by=None,
            approved_at=None,
            used_at=None,
        )

    def proposal(self, proposal_id: str) -> Proposal | None:
        with self._read() as db:
            row = db.execute(
                "SELECT * FROM proposals WHERE proposal_id = ?", (proposal_id,)
            ).fetchone()
        return None if row is None else _to_proposal(row)

    def approve_proposal(
        self,
        *,
        proposal_id: str,
        approved_by: str,
        now: datetime,
        only_admins_count: bool = False,
    ) -> Proposal | None:
        """Segna il secondo paio d'occhi, o restituisce None.

        Le condizioni **stanno nella `WHERE`**, quella su `proposed_by`
        compresa: si approva solo cio' che non e' gia' approvato, non e' gia'
        speso, e **non l'ha proposto chi sta approvando**. Fra un controllo a
        parte e questo `UPDATE` starebbe la finestra in cui due approvazioni si
        accavallano — e la regola di S6 sarebbe garantita da un `if` invece che
        dalla transazione.

        **L'unica eccezione e' nella stessa `WHERE`** (D564): chi propone
        approva solo se **nessun altro operatore e' in servizio** — Admin o
        Moderator, revocati esclusi. Col primo collega insediato si richiude.

        `only_admins_count` (D725, avvisi): fra i colleghi contano i soli Admin.
        """
        # Il filtro sul ruolo sta nella stessa `WHERE`: e' la transazione a
        # garantire la regola, non un `if` prima.
        role_filter = " AND role = ?" if only_admins_count else ""
        params: tuple[str, ...] = (
            approved_by,
            now.isoformat(),
            proposal_id,
            approved_by,
            *((AdminRole.admin.value,) if only_admins_count else ()),
            approved_by,
        )
        with self._write() as db:
            cursor = db.execute(
                "UPDATE proposals SET approved_by = ?, approved_at = ? "
                "WHERE proposal_id = ? AND approved_by IS NULL AND used_at IS NULL "
                "AND (proposed_by <> ? OR NOT EXISTS ("
                f"SELECT 1 FROM operators WHERE revoked_at IS NULL{role_filter} "
                "AND operator_id <> ?)) "
                # Un avviso si approva solo se e' ancora la bozza proposta (C1).
                "AND (power <> ? OR EXISTS (SELECT 1 FROM announcements a "
                "WHERE a.id = proposals.subject_id AND a.state = 'draft' "
                "AND 'sha256:' || a.content_sha256 = proposals.action))",
                (*params, Power.announcement_publish.value),
            )
            if cursor.rowcount == 0:
                return None

        return self.proposal(proposal_id)

    def spend_proposal(self, *, proposal_id: str, now: datetime) -> Proposal | None:
        """Ritira l'autorizzazione, **una volta sola**, o restituisce None.

        `used_at IS NULL` sta nella `WHERE` e non in un `if` prima: e' l'unico
        punto in cui due esecuzioni simultanee della stessa azione irreversibile
        si escludono davvero — un controllo fuori dalla transazione le
        lascerebbe passare tutt'e due.
        """
        with self._write() as db:
            cursor = db.execute(
                "UPDATE proposals SET used_at = ? "
                "WHERE proposal_id = ? AND approved_by IS NOT NULL AND used_at IS NULL",
                (now.isoformat(), proposal_id),
            )
            if cursor.rowcount == 0:
                return None

        return self.proposal(proposal_id)

    # --- console: step-up (D369, D532a) -----------------------------------

    def issue_step_up(
        self,
        *,
        token_hash: str,
        operator_id: str,
        credential_id: str,
        verified_at: datetime,
        stale_before: datetime | None = None,
    ) -> None:
        """Registra una prova appena verificata; toglie quelle ormai vecchie."""
        with self._write() as db:
            if stale_before is not None:
                db.execute(
                    "DELETE FROM step_up_proofs WHERE verified_at < ?",
                    (stale_before.isoformat(),),
                )
            db.execute(
                "INSERT INTO step_up_proofs "
                "(token_hash, operator_id, credential_id, verified_at) VALUES (?, ?, ?, ?)",
                (token_hash, operator_id, credential_id, verified_at.isoformat()),
            )

    def redeem_step_up(
        self, *, token_hash: str, operator_id: str, now: datetime
    ) -> tuple[str, datetime] | None:
        """Spende la prova **di questo operatore**, una volta sola.

        Torna `(credential_id, verified_at)` o None. `used_at IS NULL` sta nella
        `WHERE`, come in `spend_proposal`: due richieste simultanee con la
        stessa prova non passano tutt'e due.
        """
        with self._write() as db:
            row = db.execute(
                "SELECT credential_id, verified_at FROM step_up_proofs "
                "WHERE token_hash = ? AND operator_id = ? AND used_at IS NULL",
                (token_hash, operator_id),
            ).fetchone()
            if row is None:
                return None
            cursor = db.execute(
                "UPDATE step_up_proofs SET used_at = ? WHERE token_hash = ? AND used_at IS NULL",
                (now.isoformat(), token_hash),
            )
            if cursor.rowcount == 0:
                return None
        return row["credential_id"], datetime.fromisoformat(row["verified_at"])

    # --- console: passkey (D366) ------------------------------------------

    def create_passkey(
        self,
        *,
        credential_id: bytes,
        operator_id: str,
        public_key: bytes,
        sign_count: int,
        device_type: str,
        now: datetime,
    ) -> Credential:
        """Registra una passkey.

        `INSERT` e non `INSERT OR REPLACE`: registrare due volte la stessa
        credenziale deve **fallire**, non azzerarne il contatore — sarebbe il
        modo piu' comodo di far dimenticare al server una clonazione gia' vista.
        """
        with self._write() as db:
            db.execute(
                "INSERT INTO passkeys (credential_id, operator_id, public_key, sign_count, "
                "device_type, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    credential_id.hex(),
                    operator_id,
                    public_key.hex(),
                    sign_count,
                    device_type,
                    now.isoformat(),
                ),
            )
        return Credential(
            credential_id=credential_id,
            operator_id=operator_id,
            public_key=public_key,
            sign_count=sign_count,
            device_type=device_type,
            created_at=now,
            last_used_at=None,
        )

    def passkey_by_id(self, credential_id: bytes) -> Credential | None:
        with self._read() as db:
            row = db.execute(
                "SELECT * FROM passkeys WHERE credential_id = ?", (credential_id.hex(),)
            ).fetchone()
        return None if row is None else _to_credential(row)

    def passkeys_of(self, operator_id: str) -> list[Credential]:
        with self._read() as db:
            rows = db.execute(
                "SELECT * FROM passkeys WHERE operator_id = ? ORDER BY created_at",
                (operator_id,),
            ).fetchall()
        return [_to_credential(row) for row in rows]

    def touch_passkey(self, *, credential_id: bytes, sign_count: int, now: datetime) -> None:
        """Segna l'uso e **alza** il contatore.

        Si scrive il valore nuovo solo se e' maggiore: una risposta fuori
        ordine non deve poter abbassare il contatore, o il controllo di
        clonazione perderebbe memoria di quel che ha gia' visto.
        """
        with self._write() as db:
            db.execute(
                "UPDATE passkeys SET sign_count = MAX(sign_count, ?), last_used_at = ? "
                "WHERE credential_id = ?",
                (sign_count, now.isoformat(), credential_id.hex()),
            )

    def reset_operator_keys(
        self, operator_id: str, *, role: AdminRole, power: Power, reason: str, now: datetime
    ) -> bool:
        """Toglie passkey, sfide, prove e sessioni di un operatore in servizio
        (R105): la chiave persa puo' essere in mano d'altri, e cio' che ha
        aperto non deve sopravviverle. `False` se non c'e' o e' revocato.

        **La riga del registro nella stessa transazione** (S4): in due, un
        guasto fra le due toglieva le chiavi senza lasciarne traccia.
        """
        with self._write() as db:
            if not db.execute(
                "SELECT 1 FROM operators WHERE operator_id = ? AND revoked_at IS NULL",
                (operator_id,),
            ).fetchone():
                return False
            for table in ("step_up_proofs", "passkey_challenges", "passkeys", "operator_sessions"):
                db.execute(f"DELETE FROM {table} WHERE operator_id = ?", (operator_id,))
            self._audit_row(
                db,
                operator_id=operator_id,
                role=role,
                power=power,
                subject_id=operator_id,
                reason=reason,
                allowed=True,
                now=now,
            )
        return True

    def delete_passkey(self, credential_id: bytes) -> None:
        with self._write() as db:
            db.execute("DELETE FROM passkeys WHERE credential_id = ?", (credential_id.hex(),))

    def create_passkey_challenge(
        self,
        *,
        challenge: bytes,
        operator_id: str,
        purpose: str,
        now: datetime,
        expires_at: datetime,
    ) -> None:
        """Posa la sfida, **sostituendo** quella che c'era.

        `REPLACE` qui e' voluto, al contrario che per le passkey: chiedere una
        sfida nuova deve invalidare la precedente, o due resterebbero firmabili
        insieme e la piu' vecchia sarebbe una finestra che nessuno chiude.
        """
        with self._write() as db:
            db.execute(
                "INSERT OR REPLACE INTO passkey_challenges "
                "(operator_id, purpose, challenge, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    operator_id,
                    purpose,
                    challenge.hex(),
                    now.isoformat(),
                    expires_at.isoformat(),
                ),
            )

    def spend_passkey_challenge(
        self, *, operator_id: str, purpose: str, now: datetime
    ) -> bytes | None:
        """Consuma la sfida e la restituisce, o None se non vale piu'.

        **Si cancella sempre, anche scaduta e anche se la risposta poi
        fallira'**: una sfida presentata ha finito il suo mestiere, e lasciarla
        in piedi darebbe a chi ritenta la stessa finestra una seconda volta —
        che e' esattamente il replay da cui questa riga difende.

        Lettura e cancellazione **nella stessa transazione**: fra un `SELECT` e
        un `DELETE` separati starebbe la finestra in cui due risposte spendono
        la medesima sfida.
        """
        with self._write() as db:
            row = db.execute(
                "SELECT challenge, expires_at FROM passkey_challenges "
                "WHERE operator_id = ? AND purpose = ?",
                (operator_id, purpose),
            ).fetchone()
            if row is None:
                return None
            db.execute(
                "DELETE FROM passkey_challenges WHERE operator_id = ? AND purpose = ?",
                (operator_id, purpose),
            )
            if datetime.fromisoformat(row["expires_at"]) <= now:
                return None
            return bytes.fromhex(row["challenge"])

    def append_audit(
        self,
        *,
        operator_id: str,
        role: AdminRole,
        power: Power,
        subject_id: str | None,
        reason: str | None,
        allowed: bool,
        now: datetime,
    ) -> AuditEntry:
        """Aggiunge una riga al registro, e restituisce quella scritta (S4).

        Lettura e scrittura **nella stessa transazione**, come per la sequenza
        del log delle cordate: due azioni simultanee che leggessero entrambe la
        stessa ultima impronta si incatenerebbero tutt'e due alla medesima riga,
        e la catena si spezzerebbe da sola senza che nessuno l'abbia toccata.
        """
        with self._write() as db:
            return self._audit_row(
                db,
                operator_id=operator_id,
                role=role,
                power=power,
                subject_id=subject_id,
                reason=reason,
                allowed=allowed,
                now=now,
            )

    @staticmethod
    def _audit_row(
        db: sqlite3.Connection,
        *,
        operator_id: str,
        role: AdminRole,
        power: Power,
        subject_id: str | None,
        reason: str | None,
        allowed: bool,
        now: datetime,
    ) -> AuditEntry:
        """La riga del registro, dentro la transazione di chi la chiede."""
        previous = db.execute(
            "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        seq = 1 if previous is None else previous["seq"] + 1
        prev_hash = None if previous is None else previous["entry_hash"]

        entry_hash = audit_digest(
            seq=seq,
            operator_id=operator_id,
            role=role,
            power=power,
            subject_id=subject_id,
            reason=reason,
            allowed=allowed,
            created_at=now,
            prev_hash=prev_hash,
        )
        db.execute(
            "INSERT INTO audit_log (seq, operator_id, role, power, subject_id, reason, "
            "allowed, created_at, prev_hash, entry_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                seq,
                operator_id,
                role.value,
                power.value,
                subject_id,
                reason,
                1 if allowed else 0,
                now.isoformat(),
                prev_hash,
                entry_hash,
            ),
        )

        return AuditEntry(
            seq=seq,
            operator_id=operator_id,
            role=role,
            power=power,
            subject_id=subject_id,
            reason=reason,
            allowed=allowed,
            created_at=now,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def audit_entries(self, *, since_seq: int = 0, limit: int = 200) -> list[AuditEntry]:
        """Il registro in ordine di sequenza.

        **Crescente e non decrescente**, anche se chi guarda vuole le ultime in
        cima: la catena si verifica dal principio, e restituirlo al contrario
        vorrebbe dire che ogni chiamante lo rigira prima di poterlo controllare
        — cioe' che prima o poi qualcuno se lo dimentica.
        """
        with self._read() as db:
            rows = db.execute(
                "SELECT * FROM audit_log WHERE seq > ? ORDER BY seq LIMIT ?",
                (since_seq, limit),
            ).fetchall()
        return [
            AuditEntry(
                seq=row["seq"],
                operator_id=row["operator_id"],
                role=AdminRole(row["role"]),
                power=Power(row["power"]),
                subject_id=row["subject_id"],
                reason=row["reason"],
                allowed=bool(row["allowed"]),
                created_at=datetime.fromisoformat(row["created_at"]),
                prev_hash=row["prev_hash"],
                entry_hash=row["entry_hash"],
            )
            for row in rows
        ]

    # -- gli avvisi della piattaforma (D725) ------------------------------

    def _announcement_row(self, db: sqlite3.Connection, announcement_id: str) -> dict | None:
        row = db.execute(
            f"SELECT {_ANNOUNCEMENT_COLUMNS} FROM announcements WHERE id = ?",
            (announcement_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def create_announcement(
        self, *, announcement_id: str, body_md: str, by: str, now: datetime
    ) -> dict:
        with self._write() as db:
            db.execute(
                "INSERT INTO announcements (id, state, body_md, content_sha256, created_by, "
                "created_at) VALUES (?, 'draft', ?, ?, ?, ?)",
                (announcement_id, body_md, content_digest(body_md, None), by, now.isoformat()),
            )
            row = self._announcement_row(db, announcement_id)
        assert row is not None
        return row

    def update_announcement(
        self, announcement_id: str, *, body_md: str, by: Operator, now: datetime
    ) -> dict | None:
        with self._write() as db:
            current = self._announcement_row(db, announcement_id)
            if current is None or current["state"] != "draft":
                return None
            db.execute(
                "UPDATE announcements SET body_md = ?, content_sha256 = ? "
                "WHERE id = ? AND state = 'draft'",
                (body_md, content_digest(body_md, current["image_sha256"]), announcement_id),
            )
            self._spend_announcement_proposals(db, announcement_id, by, now)
            return self._announcement_row(db, announcement_id)

    def set_announcement_image(
        self, announcement_id: str, *, image: bytes, by: Operator, now: datetime
    ) -> dict | None:
        sha = hashlib.sha256(image).hexdigest()
        with self._write() as db:
            current = self._announcement_row(db, announcement_id)
            if current is None or current["state"] != "draft":
                return None
            db.execute(
                "UPDATE announcements SET image = ?, image_sha256 = ?, content_sha256 = ? "
                "WHERE id = ? AND state = 'draft'",
                (image, sha, content_digest(current["body_md"] or "", sha), announcement_id),
            )
            self._spend_announcement_proposals(db, announcement_id, by, now)
            return self._announcement_row(db, announcement_id)

    def announcement(self, announcement_id: str) -> dict | None:
        with self._read() as db:
            return self._announcement_row(db, announcement_id)

    def announcements_for_console(self) -> list[dict]:
        with self._read() as db:
            rows = db.execute(
                f"SELECT {_ANNOUNCEMENT_COLUMNS} FROM announcements ORDER BY created_at DESC, id"
            ).fetchall()
        return [dict(row) for row in rows]

    def publish_announcement(
        self, announcement_id: str, *, content_sha256: str, now: datetime
    ) -> dict | None:
        """**L'impronta sta nella `WHERE`** (D725a, come i quattro occhi D368):
        un testo cambiato fra la spesa e qui non si pubblica."""
        with self._write() as db:
            changed = db.execute(
                "UPDATE announcements SET state = 'published', published_at = ?, "
                "seq = (SELECT COALESCE(MAX(seq), 0) + 1 FROM announcements) "
                "WHERE id = ? AND state = 'draft' AND content_sha256 = ?",
                (now.isoformat(), announcement_id, content_sha256),
            ).rowcount
            return self._announcement_row(db, announcement_id) if changed else None

    def withdraw_announcement(self, announcement_id: str, *, now: datetime) -> dict | None:
        with self._write() as db:
            changed = db.execute(
                "UPDATE announcements SET state = 'withdrawn', body_md = NULL, image = NULL, "
                "image_sha256 = NULL, withdrawn_at = ?, "
                "seq = (SELECT COALESCE(MAX(seq), 0) + 1 FROM announcements) "
                "WHERE id = ? AND state = 'published'",
                (now.isoformat(), announcement_id),
            ).rowcount
            return self._announcement_row(db, announcement_id) if changed else None

    def announcements_after(self, seq: int) -> list[dict]:
        with self._read() as db:
            rows = db.execute(
                f"SELECT {_ANNOUNCEMENT_COLUMNS} FROM announcements "
                "WHERE state IN ('published', 'withdrawn') AND seq > ? ORDER BY seq",
                (seq,),
            ).fetchall()
        return [dict(row) for row in rows]

    @classmethod
    def _spend_announcement_proposals(
        cls, db: sqlite3.Connection, announcement_id: str, by: Operator, now: datetime
    ) -> None:
        """Una modifica **spegne le proposte aperte** sull'avviso (D725, C1):
        nella stessa transazione, o un testo rimesso com'era ridarebbe valore a
        un'approvazione chiesta per un altro. Ogni proposta spenta lascia una
        riga nel registro (S4), nella stessa transazione della modifica."""
        open_ids = [
            row["proposal_id"]
            for row in db.execute(
                "SELECT proposal_id FROM proposals WHERE power = ? AND subject_id = ? AND used_at IS NULL",
                (Power.announcement_publish.value, announcement_id),
            ).fetchall()
        ]
        for proposal_id in open_ids:
            db.execute(
                "UPDATE proposals SET used_at = ? WHERE proposal_id = ? AND used_at IS NULL",
                (now.isoformat(), proposal_id),
            )
            cls._audit_row(
                db,
                operator_id=by.operator_id,
                role=by.role,
                power=Power.announcement_publish,
                subject_id=announcement_id,
                reason=f"{CANCELLED_BY_EDIT_MARK}proposta {proposal_id}",
                allowed=True,
                now=now,
            )

    def announcement_image_of(self, announcement_id: str) -> bytes | None:
        """L'immagine di un avviso per id, bozza compresa: solo per la console."""
        with self._read() as db:
            row = db.execute(
                "SELECT image FROM announcements WHERE id = ?", (announcement_id,)
            ).fetchone()
        return bytes(row["image"]) if row is not None and row["image"] is not None else None

    def announcement_image(self, image_sha256: str) -> bytes | None:
        with self._read() as db:
            row = db.execute(
                "SELECT image FROM announcements WHERE image_sha256 = ? AND state = 'published'",
                (image_sha256,),
            ).fetchone()
        return bytes(row["image"]) if row is not None and row["image"] is not None else None


def _parameter(db: sqlite3.Connection, key: str, seed: int) -> int:
    """Il parametro scritto dalla console (D614), o il seme del codice."""
    row = db.execute("SELECT value FROM platform_parameters WHERE key = ?", (key,)).fetchone()
    return seed if row is None else int(row["value"])


def _confirm_in(
    db: sqlite3.Connection, table: str, recipient_id: str, senders: list[str]
) -> list[str]:
    if not senders:
        return []
    marks = ",".join("?" * len(senders))
    # **Solo quel che e' uscito** (Codex ciclo 9, c9-M1-1): una riga
    # ripubblicata dopo il `GET` ha `offered_at` nullo, e il telefono non l'ha
    # vista.
    where = f"recipient_id = ? AND sender_id IN ({marks}) AND offered_at IS NOT NULL"
    rows = db.execute(
        f"SELECT sender_id FROM {table} WHERE {where}", (recipient_id, *senders)
    ).fetchall()
    db.execute(f"DELETE FROM {table} WHERE {where}", (recipient_id, *senders))
    return [row["sender_id"] for row in rows]


def _drop_refresh_keys(db: sqlite3.Connection, *, owner_id: str, reader_id: str) -> None:
    """Le chiavi di un avviso consegnato, **nella sua transazione** (Codex ciclo
    10, L3-2) e **solo se non servono piu'**: restano finche' resta la coppia
    (D633) o un avviso ancora da consegnare."""
    db.execute(
        """
        DELETE FROM community_photo_keys
         WHERE owner_id = ? AND reader_id = ?
           AND NOT EXISTS (
                SELECT 1 FROM community_likes
                 WHERE (liker_id = ? AND liked_id = ?) OR (liker_id = ? AND liked_id = ?)
           )
           AND NOT EXISTS (
                SELECT 1 FROM community_card_refreshes
                 WHERE sender_id = ? AND recipient_id = ?
           )
        """,
        (owner_id, reader_id, owner_id, reader_id, reader_id, owner_id, owner_id, reader_id),
    )


def _blocked_in(db: sqlite3.Connection, one: str, other: str) -> bool:
    """Un blocco in uno dei due versi, **dentro** la transazione di chi scrive
    (Codex ciclo 10, L3-4): letto prima, un blocco passato in mezzo non valeva."""
    row = db.execute(
        """
        SELECT COUNT(*) AS n FROM community_blocks
         WHERE (blocker_id = ? AND blocked_id = ?)
            OR (blocker_id = ? AND blocked_id = ?)
        """,
        (one, other, other, one),
    ).fetchone()
    return row["n"] > 0


def _in_party(db: sqlite3.Connection, activity_id: str, user_id: str) -> bool:
    """Se [user_id] ha aderito e non si e' tirato indietro dopo (D634).

    **Il rifiuto conta solo se e' l'ultima parola**: chi rifiuta e poi entra
    (D396) ha `declined_at` azzerato da `member_joined`, e in cordata c'e' di
    nuovo — gli orari non bastano a ordinarli, due gesti nello stesso istante
    si somigliano.
    """
    row = db.execute(
        "SELECT joined_at, declined_at, left_at FROM activity_members "
        "WHERE activity_id = ? AND user_id = ?",
        (activity_id, user_id),
    ).fetchone()
    if row is None or row["joined_at"] is None or row["left_at"] is not None:
        return False
    return row["declined_at"] is None


def _parked(tag: str) -> str:
    """Il segnaposto delle cordate di un rifugio la cui gestione nuova non
    ha ancora un account (D901). Non e' un `user_id`: nessuno ci entra."""
    return f"handover:{tag}"


def _hand_over_refuge(
    db: sqlite3.Connection, old_id: str, new_id: str, *, enquiries: bool = True
) -> None:
    """Le cordate col rifugio e le domande in attesa passano da [old_id] a
    [new_id] (D901, Codex c17-M3). **La nuova legge da capo**: la consegna
    riparte da zero, la sua e' un'altra casella. Le domande gia' risposte
    restano: sono una risposta della gestione di prima."""
    if old_id == new_id:
        return
    # Gia' in cordata di suo: legge gia', la riga della vecchia se ne va.
    db.execute(
        "UPDATE OR IGNORE activity_members SET user_id = ?, delivered_seq = 0, "
        "delivered_at = NULL WHERE user_id = ? AND as_refuge = 1",
        (new_id, old_id),
    )
    db.execute("DELETE FROM activity_members WHERE user_id = ? AND as_refuge = 1", (old_id,))
    if not enquiries:
        return
    db.execute(
        "UPDATE enquiries SET refuge_id = ? WHERE refuge_id = ? AND answered_at IS NULL",
        (new_id, old_id),
    )


def _mark_as_refuge(
    db: sqlite3.Connection,
    activity_id: str,
    subject_id: str,
    payload: Mapping[str, object] | None,
) -> None:
    """Segna chi e' stato chiamato **col tag del registro** (spec ruoli, D198).

    Decide il tag con cui si e' invitato o avvisato, non chi lo riceve: la
    stessa mail chiamata col suo `@usertag` e' una persona e legge tutto.
    Il segno non si toglie: una volta entrato da rifugio, legge da rifugio.
    """
    tag = str((payload or {}).get("user_tag", "")).lower()
    if db.execute("SELECT 1 FROM refuge_registry WHERE tag = ?", (tag,)).fetchone():
        db.execute(
            "UPDATE activity_members SET as_refuge = 1 WHERE activity_id = ? AND user_id = ?",
            (activity_id, subject_id),
        )


def _apply_membership(
    db: sqlite3.Connection,
    activity_id: str,
    kind: OperationKind,
    subject_id: str | None,
    payload: Mapping[str, object] | None,
    now: datetime,
) -> None:
    """Tiene allineata la cordata a quel che il log ha appena detto.

    La tabella dei membri e' una **proiezione** del log, non una seconda verita':
    serve a rispondere "questo puo' leggere?" senza rileggere tutto ogni volta.
    Se le due divergessero, il log ha ragione.
    """
    if subject_id is None:
        return

    if kind is OperationKind.member_invited:
        # **`invited_at` si scrive anche sul conflitto**, e non e' un dettaglio:
        # chi era stato solo avvisato (D98) ha gia' la sua riga qui, e senza
        # questa data l'invito **non lascerebbe traccia** — per il server quella
        # persona resterebbe una che ha ricevuto un avviso e nient'altro,
        # quindi in sola lettura, quindi incapace perfino di entrare in cordata.
        #
        # `COALESCE` e non `excluded.invited_at`: **il primo invito e' quello
        # che conta**, e reinvitare qualcuno non gli sposta la data in avanti —
        # sarebbe riscrivere quando e' stato chiamato.
        db.execute(
            """
            INSERT INTO activity_members (activity_id, user_id, invited_at)
            VALUES (?, ?, ?)
            ON CONFLICT (activity_id, user_id) DO UPDATE SET
                left_at    = NULL,
                -- **Chi era uscito accetta di nuovo** (D697): senza, un
                -- reinvito lo rimetteva in cordata senza chiederglielo, e
                -- l'invito non gli compariva.
                joined_at   = CASE WHEN activity_members.left_at IS NULL
                                   THEN activity_members.joined_at END,
                declined_at = CASE WHEN activity_members.left_at IS NULL
                                   THEN activity_members.declined_at END,
                invited_at = COALESCE(activity_members.invited_at, excluded.invited_at)
            """,
            (activity_id, subject_id, now.isoformat()),
        )
        _mark_as_refuge(db, activity_id, subject_id, payload)
    elif kind is OperationKind.member_joined:
        # **`read_only` non si tocca qui**, e non e' una dimenticanza: a dire
        # che questa persona non e' piu' in sola lettura e' `invited_at`
        # (`is_read_only`), scritto da chi la invita. Azzerarlo anche qui
        # sarebbe una seconda risposta alla stessa domanda, e due risposte
        # divergono: chi entrasse senza essere stato invitato si toglierebbe da
        # se' il divieto, che e' precisamente cio' che D98 non vuole.
        db.execute(
            """
            INSERT INTO activity_members (activity_id, user_id, joined_at)
            VALUES (?, ?, ?)
            ON CONFLICT (activity_id, user_id)
            DO UPDATE SET joined_at = excluded.joined_at, left_at = NULL,
                          declined_at = NULL
            """,
            (activity_id, subject_id, now.isoformat()),
        )
    elif kind is OperationKind.member_notified:
        # Sul conflitto si tocca **solo chi era uscito**: se quella persona e'
        # gia' in cordata, notificarla non deve **retrocederla** a sola
        # lettura. Un avviso non toglie diritti a nessuno.
        db.execute(
            """
            INSERT INTO activity_members (activity_id, user_id, joined_at, read_only)
            VALUES (?, ?, ?, 1)
            ON CONFLICT (activity_id, user_id) DO UPDATE SET
                -- **Chi era uscito torna in lettura** (D697): come una riga
                -- nuova, senza l'invito di prima.
                joined_at   = excluded.joined_at,
                read_only   = 1,
                invited_at  = NULL,
                declined_at = NULL,
                left_at     = NULL
             WHERE activity_members.left_at IS NOT NULL
            """,
            (activity_id, subject_id, now.isoformat()),
        )
        _mark_as_refuge(db, activity_id, subject_id, payload)
    elif kind is OperationKind.member_left:
        db.execute(
            "UPDATE activity_members SET left_at = ? WHERE activity_id = ? AND user_id = ?",
            (now.isoformat(), activity_id, subject_id),
        )
    elif kind is OperationKind.member_status_set:
        # **Il rifiuto e' una risposta, e va segnata** (D375). Senza questa riga
        # `pending_invitations` continuava a chiamare in sospeso un invito a cui
        # era gia' stato detto di no: il server lo rielencava a ogni sync, il
        # telefono lo riscriveva, e la carta tornava finche' non la si accettava.
        #
        # **Non e' un'uscita**: `left_at` resta vuoto, il canale continua ad
        # arrivare e il compagno resta nel pannello col suo rosso — e' il punto
        # di D374, e cancellare la riga cancellerebbe la risposta.
        #
        # Solo `declined`: gli altri stati che un membro dichiara su se' stesso
        # non dicono niente sull'invito.
        if str((payload or {}).get("status", "")) == DECLINED:
            # **E il rifiuto diventa un avviso** (D379). Chi ha detto di no non
            # viene in cordata, ma puo' benissimo essere una **persona da
            # contattare**: la catena di sicurezza non dipende dalla risposta
            # che ha dato all'invito — «non vengo» non e' «non voglio sapere se
            # rientri». `read_only = 1` lo mette in `notifications()`, e da li'
            # avvio, cambio di obiettivo e rientro lo raggiungono.
            #
            # **Non gli toglie niente**: `is_read_only` vieta di scrivere a chi
            # ha `read_only` **e** nessun `invited_at`, e l'invito quella data
            # ce l'ha. Un rifiuto non e' una retrocessione — chi cambia idea
            # entra ancora, e il suo `member_joined` passa.
            db.execute(
                """
                UPDATE activity_members
                   SET declined_at = ?,
                       read_only   = 1
                 WHERE activity_id = ? AND user_id = ? AND declined_at IS NULL
                """,
                (now.isoformat(), activity_id, subject_id),
            )
    elif kind is OperationKind.member_revoked:
        # L'autore toglie qualcuno (D139). La stessa riga di `member_left`: da
        # qui in poi quella persona non legge piu' il canale, e come ci sia
        # arrivata — uscendo o essendo tolta — lo racconta il log, che e'
        # append-only e non si riscrive.
        db.execute(
            "UPDATE activity_members SET left_at = ? WHERE activity_id = ? AND user_id = ?",
            (now.isoformat(), activity_id, subject_id),
        )


def _sheet_plan(row: sqlite3.Row | None, now: datetime) -> dict[str, str] | None:
    """Il piano sul foglio di una persona (D884): `None` = vale Base adesso.

    Valido come lo legge il server (D745e): un Pro scaduto e' Base."""
    if row is None:
        return None
    try:
        plan = plans.Plan(row["plan"])
    except ValueError:
        return None
    expires = row["expires_at"]
    held = plans.AccountPlan(
        plan=plan,
        expires_at=None if expires is None else datetime.fromisoformat(expires),
        verified_at=None,
    )
    if held.effective(now) is plans.Plan.BASE:
        return None
    return {"plan": plan.value, "expires_at": expires, "source": row["store"]}


def _plan_of(payload: str | None) -> dict[str, object] | None:
    """Il piano dentro il payload di `activity_shared` o `plan_updated` (D216).

    **Solo la chiave `plan`, e non il payload intero.** Attorno al piano viaggia
    dell'altro — `author_tag`, `share_days` — che riguarda il canale e non
    l'uscita: chi non ha ancora risposto sta guardando una via e un orario per
    decidere, non le impostazioni di condivisione di qualcun altro.

    Illeggibile vuol dire nessuno: un invito senza piano si vede lo stesso
    (vedi [Invitation.plan]), e inventarne uno da un payload rotto direbbe a
    chi legge un'ora di rientro che nessuno ha scritto.
    """
    if payload is None:
        return None
    try:
        plan = json.loads(payload).get("plan")
    except (json.JSONDecodeError, AttributeError):
        return None
    return plan if isinstance(plan, dict) else None


def _normalised(when: object) -> str | None:
    """L'istante come lo scrive il server, o None.

    **Non si conserva la stringa del client.** Le due parti scrivono ISO in due
    forme diverse — `...000Z` da Dart, `...+00:00` da Python — e il watchdog le
    confronta in SQL, cioe' **come testo**: due scritture dello stesso istante
    darebbero due ordinamenti diversi. Un'ora di rientro sbagliata e' il genere
    di errore che fa partire un avviso quando non serve, o non lo fa partire.

    Illeggibile non arriva qui: `require_well_formed` l'ha gia' rifiutata (422)
    — un watchdog spento in silenzio era un 201 su un'ora che nessuno leggeva.
    """
    if not isinstance(when, str):
        return None
    return datetime.fromisoformat(when).astimezone(UTC).isoformat()


def _datetime_or_none(value: str | None) -> datetime | None:
    return None if value is None else datetime.fromisoformat(value)


def _apply_watch(
    db: sqlite3.Connection,
    activity_id: str,
    kind: OperationKind,
    payload: dict[str, object],
) -> None:
    """Tiene aggiornato quel che serve al watchdog (D7).

    Due sole cose, **estratte da quel che arriva** e mai inventate: l'ora di
    rientro dichiarata nel piano, e l'ultimo stato che il dispositivo ha detto.
    Sono una proiezione del log come la cordata, non una seconda verita': se le
    due divergessero, il log ha ragione.
    """
    if kind in (OperationKind.activity_shared, OperationKind.plan_updated):
        plan = payload.get("plan")
        declared = plan.get("return_deadline") if isinstance(plan, dict) else None
        # Anche quando e' `None`: togliere l'ora di rientro correggendo il
        # piano deve **spegnere** il watchdog, non lasciarlo acceso su un'ora
        # che nessuno ha piu' dichiarato.
        db.execute(
            "UPDATE shared_activities SET return_deadline = ? WHERE activity_id = ?",
            (_normalised(declared), activity_id),
        )
    elif kind is OperationKind.activity_status_set:
        status = payload.get("status")
        if isinstance(status, str):
            db.execute(
                "UPDATE shared_activities SET last_status = ? WHERE activity_id = ?",
                (status, activity_id),
            )


#: Le righe di `crowding_plans` di un'attivita': **prefisso esatto, mai `LIKE`**
#: (R88). Con `LIKE` un `_` o un `%` nell'id facevano da jolly sulle righe di
#: tutti.
_PLANS_OF = "substr(row_id, 1, ?) = ?"


def _plans_of(activity_id: str) -> tuple[int, str]:
    prefix = f"{activity_id}:"
    return (len(prefix), prefix)


def _apply_crowding(
    db: sqlite3.Connection,
    activity_id: str,
    kind: OperationKind,
    payload: dict[str, object],
    now: datetime,
) -> None:
    """Conta l'uscita che sta passando (D213).

    **Il server e' un nodo, e conta quel che gli passa davanti.** Non e' un
    dato in piu' che sale: e' una lettura di quel che c'e' gia', ed e' quel
    che permette al numero di tornare — se contasse solo chi accende un
    interruttore, il totale sarebbe un pavimento e nessuno saprebbe di quanto.

    **Senza l'autore**: `payload` contiene `author_tag`, e questa funzione non
    lo guarda. Il nominativo sale per conto suo, con «Pubblica nella
    Community», e la tabella non ha una colonna dove metterlo comunque.

    `row_id` deterministico sull'attivita' e sul ruolo: correggere il piano
    **aggiorna** le stesse due righe invece di aggiungerne altre due. Senza,
    una cordata che corregge tre volte conterebbe per sei.
    """
    # **Annullare toglie le righe** (D285): un'uscita annullata non e' gente in
    # parete, e lasciarla contare terrebbe una cordata fantasma fino alla
    # scadenza del giorno. Da quando pianificare basta a farsi contare, ogni
    # ripensamento passa di qui — prima erano le sole condivisioni.
    if kind is OperationKind.activity_status_set:
        if payload.get("status") in _STATUS_WITHOUT_CROWDING:
            db.execute(f"DELETE FROM crowding_plans WHERE {_PLANS_OF}", _plans_of(activity_id))
        return

    if kind not in (OperationKind.activity_shared, OperationKind.plan_updated):
        return

    plan = payload.get("plan")
    rows = declared_in(plan, party_max=_parameter(db, parameters.CROWDING_PARTY_MAX, PARTY_MAX))

    # Prima si tolgono le righe di questa attivita', poi si riscrivono: un
    # piano corretto puo' aver **perso** il ripiego, o essere passato a
    # `project`, e lasciare la riga vecchia conterebbe una cordata su una via
    # che nessuno ha piu' dichiarato.
    db.execute(f"DELETE FROM crowding_plans WHERE {_PLANS_OF}", _plans_of(activity_id))

    for row in rows:
        db.execute(
            """
            INSERT INTO crowding_plans
                (row_id, route, wall, day, attack_from, attack_to,
                 is_fallback, user_tag, people, sent_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (
                # **Il giorno entra nella chiave** (D285): una finestra scrive
                # una riga per ogni suo giorno, e senza la data le righe si
                # sovrascriverebbero l'una con l'altra — ne resterebbe una
                # sola, e la finestra conterebbe come un giorno solo.
                #
                # **`fallback` senza numero regge perche' ce n'e' uno solo**
                # (D362a): un piano ne dichiara fino a quattro, ma nel
                # conteggio entra il primo. Il giorno in cui `declared_in` ne
                # restituisse piu' d'uno questa chiave **collide**, e le righe
                # si sovrascriverebbero a vicenda **senza nessun errore** — va
                # a `fallback1`, `fallback2`, … nello stesso commit.
                f"{activity_id}:{'fallback' if row.is_fallback else 'target'}:{day_key(row.day)}",
                row.route,
                row.wall,
                day_key(row.day),
                row.attack_from.isoformat() if row.attack_from else None,
                row.attack_to.isoformat() if row.attack_to else None,
                1 if row.is_fallback else 0,
                max(row.people, 1),
                now.isoformat(),
            ),
        )


def _levels_from_column(text: str) -> dict[str, str]:
    """La mappa dei livelli (D679). Una riga di prima ha una parola sola: nessun livello."""
    if not text.startswith("{"):
        return {}
    decoded = json.loads(text)
    return {
        key: value
        for key, value in decoded.items()
        if isinstance(key, str) and isinstance(value, str)
    }


def _to_community_profile(row: sqlite3.Row) -> CommunityProfile:
    """Il profilo intero, contatto compreso: solo per uso interno."""
    return CommunityProfile(
        user_id=row["user_id"],
        gender=row["gender"],
        birth_year=row["birth_year"],
        city=row["city"],
        bio=row["bio"],
        wall_profiles=row["wall_profiles"],
        hold_types=row["hold_types"],
        rock_types=row["rock_types"],
        trad_capable=None if row["trad_capable"] is None else bool(row["trad_capable"]),
        equipment_levels=_levels_from_column(row["equipment_level"]),
        rating=row["rating"],
        rating_count=row["rating_count"],
        contact_channel=row["contact_channel"],
        contact_value=row["contact_value"],
        joined_at=datetime.fromisoformat(row["joined_at"]),
        public_key=row["public_key"],
        style=row["style"],
        medals=_medals_from_column(row["medals"]),
    )


def _medals_from_column(raw: str | None) -> tuple[str, ...]:
    """Le medaglie dalla colonna: NULL o JSON storto = nessuna."""
    if raw is None:
        return ()
    try:
        decoded = json.loads(raw)
    except ValueError:
        return ()
    return known_medals(decoded) if isinstance(decoded, list) else ()


def _to_photo(row: sqlite3.Row) -> CommunityPhoto:
    """Una riga di `community_photos`, cosi' com'e'.

    Il server **non guarda dentro**: la pubblica non la interpreta, le cifrate
    non le sa nemmeno leggere.

    **`with_key` non ha un default, ed e' voluto**: chi legge una foto deve
    dire ogni volta se sta servendo una ricerca (dove la chiave non esce, D42)
    o una consegna. Un default renderebbe la scelta invisibile, e la scelta e'
    il punto.
    """
    return CommunityPhoto(
        position=row["position"],
        blob=row["blob"],
        nonce=row["nonce"],
        mac=row["mac"],
        key_id=row["key_id"],
    )


def _to_proposal(row: sqlite3.Row) -> Proposal:
    def when(name: str) -> datetime | None:
        return datetime.fromisoformat(row[name]) if row[name] else None

    return Proposal(
        proposal_id=row["proposal_id"],
        power=Power(row["power"]),
        subject_id=row["subject_id"],
        reason=row["reason"],
        action=row["action"],
        proposed_by=row["proposed_by"],
        proposed_at=datetime.fromisoformat(row["proposed_at"]),
        expires_at=datetime.fromisoformat(row["expires_at"]),
        approved_by=row["approved_by"],
        approved_at=when("approved_at"),
        used_at=when("used_at"),
    )


def _to_credential(row: sqlite3.Row) -> Credential:
    """La riga come la legge il resto del codice.

    `credential_id` e `public_key` tornano **byte**: si conservano in esadecimale
    perche' SQLite tratti male i BLOB e' una noia che non serve, ma chi verifica
    una firma lavora sui byte, e lasciargli fare la conversione vorrebbe dire
    che prima o poi qualcuno la dimentica.
    """
    return Credential(
        credential_id=bytes.fromhex(row["credential_id"]),
        operator_id=row["operator_id"],
        public_key=bytes.fromhex(row["public_key"]),
        sign_count=row["sign_count"],
        device_type=row["device_type"],
        created_at=datetime.fromisoformat(row["created_at"]),
        last_used_at=(datetime.fromisoformat(row["last_used_at"]) if row["last_used_at"] else None),
    )


def _to_skill(row: sqlite3.Row) -> CommunitySkill:
    """Una riga di `community_skills`, cosi' com'e'.

    **Il server non interpreta niente**: non sa cosa sia un grado, e non prova a
    dire quale casella valga per quale disciplina (D93). Legge e ridà.
    """
    return CommunitySkill(
        sport=row["sport"],
        comfort_grade=row["comfort_grade"],
        limit_grade=row["limit_grade"],
        trad_grade=row["trad_grade"],
        km_comfort=row["km_comfort"],
        ascent_comfort_metres=row["ascent_comfort_metres"],
        min_per_pitch_leader=row["min_per_pitch_leader"],
        min_per_pitch_second=row["min_per_pitch_second"],
        min_per_abseil=row["min_per_abseil"],
        confidence=row["confidence"],
        start_year=row["start_year"],
    )


def _to_community_card(row: sqlite3.Row) -> CommunityProfile:
    """Lo stesso profilo **senza contatto** (D42, ADR 0005 §3).

    Due stringhe vuote e non i valori veri: e' la stessa mossa della potatura
    verso i rifugi (D198) — quel che non deve uscire **non viene letto**,
    invece di essere letto e poi nascosto da chi disegna la carta.
    """
    return replace(_to_community_profile(row), contact_channel="", contact_value="")


def _to_operation(row: sqlite3.Row, activity_id: str) -> Operation:
    return Operation(
        seq=row["seq"],
        op_id=row["op_id"],
        activity_id=activity_id,
        actor_id=row["actor_id"],
        kind=OperationKind(row["kind"]),
        payload=json.loads(row["payload"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        prev_hash=row["prev_hash"],
        entry_hash=row["entry_hash"],
    )


def utc_now() -> datetime:
    """L'ora del server, sempre con fuso.

    Un `datetime` ingenuo confrontato con uno con fuso solleva, e la scadenza e'
    esattamente il posto dove quel confronto avviene.
    """
    return datetime.now(UTC)


def _refuse_last_admin(db: sqlite3.Connection, operator_id: str) -> None:
    """Solleva `LastAdmin` se [operator_id] e' l'ultimo Admin in servizio.

    **Dentro la transazione che scrive** (`BEGIN IMMEDIATE`): il controllo
    fatto prima, nella rotta, lascia passare due revoche incrociate di due
    Admin, ognuna convinta che resti l'altro.
    """
    row = db.execute(
        "SELECT role FROM operators WHERE operator_id = ? AND revoked_at IS NULL",
        (operator_id,),
    ).fetchone()
    if row is None or row["role"] != AdminRole.admin.value:
        return
    others = db.execute(
        "SELECT COUNT(*) AS n FROM operators "
        "WHERE role = ? AND revoked_at IS NULL AND operator_id <> ?",
        (AdminRole.admin.value, operator_id),
    ).fetchone()["n"]
    if others == 0:
        raise LastAdmin(operator_id)


def _device_side(baton: object) -> str:
    """Il testimone come lo legge il telefono: `lost` e `unsure` sono suoi (D812).

    Dicono al browser com'e' andata la ripresa; al telefono, che il testimone ce
    l'ha lui. Un'app di prima non conosce gli stati nuovi.
    """
    state = str(baton or "device")
    return "device" if state in ("lost", "unsure") else state

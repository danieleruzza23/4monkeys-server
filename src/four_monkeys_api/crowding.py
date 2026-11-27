"""Come si contano i piani anonimi di una via (D201, D213).

Il conteggio e' **la stessa regola** che sta in `apps/mobile/lib/domain/
crowding.dart`, e le due copie sono un rischio dichiarato: se divergono, il
rifugio che conta per se' (D201) e il server che conta per tutti (D213)
darebbero due numeri diversi sulla stessa via, e chi li vede accanto non
avrebbe modo di sapere quale credere.

Restano due perche' il rifugio deve poter contare **senza rete** su quel che
ha gia' ricevuto, e il server deve poter contare su righe che nessun telefono
possiede tutte.

⚠️ **Niente le tiene allineate, oggi** (R24): servirebbe una prova che dia gli
stessi piani alle due implementazioni e confronti i risultati, come
`check_wire_names.py` fa per i nomi delle operazioni. Finche' non c'e',
toccando la tolleranza qui **va toccata anche di la'** — e nessuna delle due
suite lo segnalerebbe.

**Le due cifre restano separate** fino a chi legge: sommarle direbbe che chi
ci andra' solo col brutto tempo ci va di sicuro.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

#: Il margine attorno alla finestra dichiarata.
#:
#: **Mezz'ora, e non due ore.** La finestra la dichiara chi pianifica, quindi
#: la sovrapposizione e' un **fatto** e non una stima: due cordate che dicono
#: 5–7 e 6–8 si incontrano, e non serve indovinarlo. Il margine copre il caso
#: dei bordi — 5–6 e 6:15–7 non si toccano per un quarto d'ora, e in parete
#: quelle due cordate si vedono eccome.
#:
#: Deve restare uguale a `attackTolerance` in `crowding.dart`.
ATTACK_TOLERANCE = timedelta(minutes=30)


#: Le fasce in cui cade un attacco, e l'ora in cui ognuna comincia.
#:
#: **Quattro, larghe**, e non l'ora esatta: il calendario dell'affollamento
#: risponde a «quando c'e' gente», non a «dove sara' quella persona alle 9».
#: L'ora al minuto accanto a uno `@userTag` sarebbe l'agenda di qualcuno, ed e'
#: la stessa ragione per cui `crowding_plans` non ha la colonna dell'autore.
#:
#: I confini sono quelli di una giornata in montagna e non quarti uguali: si
#: parte col buio, il primo pomeriggio e' quando si scende, e la sera e' quel
#: che resta.
DAY_SLOTS: tuple[tuple[str, int], ...] = (
    ("dawn", 0),
    ("morning", 9),
    ("afternoon", 13),
    ("evening", 18),
)


def slot_of(moment: datetime | None) -> str | None:
    """In che fascia cade un attacco, o `None` se non e' stato dichiarato.

    **Non ricade su una fascia di comodo**: chi non ha detto l'ora non ha detto
    l'ora, e attribuirgliene una inventerebbe il dato che questa funzione serve
    a sfumare.
    """
    if moment is None:
        return None
    name = DAY_SLOTS[0][0]
    for slot, starts_at in DAY_SLOTS:
        if moment.hour >= starts_at:
            name = slot
    return name


@dataclass(frozen=True, slots=True)
class Count:
    """Quante cordate ci sono, in tutto e divise in due (D201)."""

    on_target: int
    on_fallback: int

    #: Il totale, cioe' `on_target + on_fallback`. Ridondante e tenuto apposta:
    #: e' la cifra che si mostra, e ricalcolarla a ogni schermata e' il modo di
    #: sommare un giorno le due che D201 vuole separate.
    participating: int

    #: Quante **persone**, non quante cordate (D280).
    #:
    #: Sono due domande diverse e la parete risponde alla seconda: tre cordate
    #: da quattro sono dodici persone in coda all'attacco, e `participating`
    #: direbbe tre. Chi non dichiara quanti sono conta **uno** — c'e' almeno
    #: chi ha scritto il piano — e mai zero, che direbbe "una cordata di
    #: nessuno".
    people: int = 0


@dataclass(frozen=True, slots=True)
class Declared:
    """Quel che di un piano serve al conteggio, estratto dal transito (D213).

    **Non c'e' chi**: e' l'unica cosa che questo estrattore non guarda, anche
    quando il payload ce l'ha davanti (`author_tag`). Il nominativo sale per
    conto suo, con «Pubblica nella Community».
    """

    route: str
    wall: str
    day: datetime
    attack_from: datetime | None
    attack_to: datetime | None
    is_fallback: bool

    #: Quante persone e' questa cordata (D280).
    #:
    #: **Un numero, non i nomi.** Il piano porta `party` — i soli `@userTag` di
    #: chi e' stato invitato — e qui ne resta la cardinalita': serve a dire
    #: "dodici persone", e chi siano non entra in questa tabella, come non ci
    #: entra l'autore.
    people: int = 1


def _text(plan: dict, key: str) -> str:
    value = plan.get(key)
    return value.strip().lower() if isinstance(value, str) else ""


def _moment(plan: dict, key: str) -> datetime | None:
    value = plan.get(key)
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        # Un campo storto non fa fallire la condivisione: il piano deve
        # arrivare alla cordata comunque. Si perde una riga di conteggio, che
        # e' il danno minore fra i due.
        return None


#: Quanti giorni al massimo copre una finestra nel conteggio (D285).
#:
#: **Un tetto e non una fiducia**: una finestra di tre mesi scriverebbe novanta
#: righe per una cordata sola, e chi guarda una via qualunque troverebbe sempre
#: qualcuno. Oltre questo la finestra e' un progetto travestito, e i progetti
#: non si contano.
MAX_WINDOW_DAYS = 14


def _midnight_of(moment: datetime) -> datetime:
    """Il giorno di un istante, **col suo fuso**: e' quel che dichiara chi manda."""
    return datetime(moment.year, moment.month, moment.day, tzinfo=moment.tzinfo)


def _days_of(plan: dict) -> list[datetime]:
    """Su quali giorni conta questo piano (D285).

    **Una data esatta ne ha uno, una finestra tutti i suoi.** Chi dichiara
    20-23 agosto puo' essere in parete in uno qualunque di quei quattro giorni,
    e mostrarlo su nessuno lo nasconderebbe a chi guarda proprio quel giorno.
    Il numero si gonfia — quella cordata ci andra' **una volta sola** — ed e' il
    verso giusto in cui sbagliare: chi legge «tre cordate» e ne trova una ha
    una sorpresa buona, chi legge «nessuna» e trova coda ha l'altra.

    **Un progetto non conta**: non ha nessun giorno, e sceglierne uno vorrebbe
    dire farlo al posto di chi non l'ha scelto.
    """
    kind = plan.get("date_type")

    if kind == "exact":
        day = _moment(plan, "date")
        return [] if day is None else [_midnight_of(day)]

    if kind == "window":
        first = _moment(plan, "window_start")
        last = _moment(plan, "window_end")
        if first is None:
            return []
        # Una finestra senza fine e' lunga un giorno: e' quel che si sa di chi
        # ha dichiarato solo da quando.
        first = _midnight_of(first)
        last = first if last is None else _midnight_of(last)
        if last < first:
            return [first]

        span = min((last - first).days, MAX_WINDOW_DAYS - 1)
        return [first + timedelta(days=i) for i in range(span + 1)]

    return []


#: Quante persone conta al piu' una cordata nell'affollamento, autore compreso
#: (D640). E' il seme: la console lo cambia (`parameters.CROWDING_PARTY_MAX`). Un corso col suo istruttore ci sta; un piano da mille no.
PARTY_MAX = 20


def declared_in(plan: object, *, party_max: int = PARTY_MAX) -> list[Declared]:
    """Cosa contare, leggendo un piano che sta passando (D213).

    **Il server e' un nodo: il traffico gli passa davanti comunque**, e da
    quel transito ricava un numero. Non e' un dato in piu' che sale — e'
    una lettura di quel che c'e' gia', ed e' la ragione per cui V7 regge:
    cambia cosa il server *calcola*, non cosa *conserva*.

    Restituisce **fino a due righe**: l'obiettivo e il **primo** ripiego, che
    nel conteggio sono due presenze diverse su due vie diverse (D201). Il
    ripiego conta come `is_fallback`, cioe' fra chi ci andra' solo se il tempo
    gira storto.

    **Due, anche quando il piano ne porta quattro** (D362a). Dalla v68 un piano
    dichiara fino a quattro ripieghi e li manda tutti in `fallbacks`; qui se ne
    conta uno. Contarli tutti darebbe **cinque righe per giorno** — quindici su
    una finestra di tre — e chi guarda una via qualunque troverebbe sempre
    qualcuno: il numero che un rifugio legge crescerebbe per un gesto che in
    parete non porta nessuno. **Un ripiego non e' una presenza, e' una presenza
    condizionata, e quattro ripieghi non sono quattro cordate in piu'.**

    Il campo piatto basta a leggere il primo, e **`fallbacks` non si guarda**:
    chi manda la lista scrive il primo anche li' (D362e), quindi leggere tutti
    e due lo conterebbe due volte. Se un giorno si decidesse di contarli tutti,
    la chiave in `store.py` va a `fallback1..fallback4` **nello stesso commit**
    — com'e' oggi le righe si sovrascriverebbero a vicenda **senza errore**.

    Solo con una **data certa**: un progetto non ha un giorno e una finestra
    ne ha molti, e metterli in un conteggio per giorno vorrebbe dire
    sceglierne uno al posto di chi non l'ha scelto.
    """
    if not isinstance(plan, dict):
        return []

    days = _days_of(plan)
    if not days:
        return []

    attack_from = _moment(plan, "attack_window_start")
    attack_to = _moment(plan, "attack_window_end")

    # Quante persone, dai soli tag del piano (D280). **Piu' uno: l'autore**,
    # che invita gli altri e non si invita da se' — senza, una cordata di due
    # ne dichiarerebbe una. Chi non ha invitato nessuno resta uno, mai zero.
    #
    # **Tag distinti, e non piu' di `party_max`** (D640): la lista la scrive il
    # client, e senza tetto un piano solo gonfiava una via a piacere.
    party = plan.get("party")
    named = (
        {tag.strip().lower() for tag in party if isinstance(tag, str) and tag.strip()}
        if isinstance(party, list)
        else set()
    )
    people = 1 + min(len(named), party_max - 1)

    rows: list[Declared] = []
    for name, wall, is_fallback in (
        ("target", "target_wall", False),
        ("fallback", "fallback_wall", True),
    ):
        route = _text(plan, name)
        if not route:
            continue
        # Una riga **per ogni giorno** della finestra: su una data esatta il
        # ciclo gira una volta sola, ed e' lo stesso codice.
        for day in days:
            rows.append(
                Declared(
                    route=route,
                    wall=_text(plan, wall),
                    day=day,
                    attack_from=attack_from,
                    attack_to=attack_to,
                    is_fallback=is_fallback,
                    people=people,
                )
            )

    return rows


def attack_window(
    attack_from: datetime | None, attack_to: datetime | None
) -> tuple[datetime, datetime] | None:
    """La finestra dichiarata, o None se non e' stata dichiarata affatto.

    Chi dichiara solo l'ora d'inizio ha una finestra lunga zero, che col
    margine diventa comunque un'ora: e' quel che si puo' dire di chi ha detto
    "alle 5" e basta.
    """
    if attack_from is None:
        return None
    # Una fine prima dell'inizio non si corregge indovinando: si tiene
    # l'inizio, che e' il dato di cui ci si puo' fidare.
    if attack_to is None or attack_to < attack_from:
        return (attack_from, attack_from)
    return (attack_from, attack_to)


def near_in_time(a: tuple[datetime, datetime] | None, b: tuple[datetime, datetime] | None) -> bool:
    """Se due cordate si incontrano in parete.

    **Sovrapposizione fra intervalli**, non distanza fra due istanti: e' la
    differenza fra usare quel che l'utente ha dichiarato e ricostruirlo. Due
    finestre 5–9 e 8–10 si sovrappongono per un'ora — con la distanza fra i
    soli inizi, tre ore, sarebbero risultate lontane.

    La relazione **non e' transitiva**: 5–6, 6–7 e 7–8 fanno due coppie che si
    toccano e una che no. Non e' un difetto da togliere, e' come stanno le
    cose in parete — e per questo il conteggio e' per cordata e non per
    casella.

    Chi **non dichiara** la finestra non e' vicino a nessuno, nemmeno a un
    altro che non l'ha dichiarata: due cordate senza orario possono attaccare
    a dodici ore di distanza, e dire che sono insieme sarebbe inventarsi un
    dato che nessuno ha dato.
    """
    if a is None or b is None:
        return False

    # Il margine si mette **una volta sola**, allargando una delle due:
    # metterlo su entrambe raddoppierebbe la tolleranza senza dirlo.
    return not (a[0] - ATTACK_TOLERANCE > b[1]) and not (a[1] + ATTACK_TOLERANCE < b[0])


def count_around(
    plans: list,
    *,
    attack_from: datetime | None,
    attack_to: datetime | None,
    exclude_row_id: str | None = None,
    whole_day: bool = False,
) -> Count:
    """Quanta gente trova chi attacca in questa finestra.

    Il numero risponde a **"chi trovo"**, quindi chi chiede non si conta da
    se': [exclude_row_id] toglie la propria riga, e senza di lui una cordata
    sola in parete ne troverebbe una.

    Chi ha dichiarato una finestra e **non e' vicino a nessuno** riceve zero:
    due cordate a dodici ore di distanza sullo stesso giorno non si incontrano
    (vedi [near_in_time]).

    Con [whole_day] la vicinanza non si guarda affatto, e si contano tutte le
    cordate del giorno. **E' un'altra domanda** — "quante ce ne sono", non
    "chi trovo" — e ha senso solo per chi non ha un'uscita propria rispetto a
    cui essere vicino: chi guarda una via prima di pianificarci sopra.
    """
    window = attack_window(attack_from, attack_to)

    on_target = 0
    on_fallback = 0
    participating = 0
    people = 0

    for plan in plans:
        if exclude_row_id is not None and plan.row_id == exclude_row_id:
            continue
        if not whole_day and not near_in_time(
            window, attack_window(plan.attack_from, plan.attack_to)
        ):
            continue

        participating += 1
        # **Almeno uno**: una riga che non dichiara quanti sono e' comunque una
        # cordata, e sommare zero la farebbe sparire dal conteggio delle
        # persone pur essendo contata fra le cordate.
        people += max(getattr(plan, "people", 1) or 1, 1)
        if plan.is_fallback:
            on_fallback += 1
        else:
            on_target += 1

    return Count(
        on_target=on_target,
        on_fallback=on_fallback,
        participating=participating,
        people=people,
    )

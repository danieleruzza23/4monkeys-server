"""Ritoccare la chiave prima di fare un danno (D369, chiude S7).

S7 chiede tre cose. Le sessioni brevi ci sono da D409, il motivo registrato da
D363; qui arriva la terza, la **riautenticazione**: prima di un'azione
distruttiva si dimostra di essere **ancora** chi ha aperto la sessione, adesso
e non mezz'ora fa.

Il buco che chiude e' concreto e non teorico: una console aperta e lasciata
incustodita. Il gettone e' valido — la sessione dura trenta minuti — e chi passa
davanti allo schermo puo' fare tutto quel che l'operatore poteva. Lo step-up
mette fra quella persona e il danno una cosa che non e' sullo schermo: la
chiave in tasca a qualcun altro, e il dito che la tocca.

**Non e' un secondo controllo di autorizzazione.** `authorise()` chiede *hai il
potere*; questo chiede *sei ancora tu*. Sono domande diverse e vanno tenute
separate: confonderle porta a credere che un ruolo verificato basti a provare
una presenza.

Quattro scelte che vale la pena non lasciare implicite.

*(a)* **La prova e' la stessa dell'accesso, e non una password.** Un secondo
segreto da digitare sarebbe una cosa in piu' da rubare — e da chiedere per
telefono a una persona stanca. `Passkeys.verify` produce gia' un `SecondFactor`
che dice **chi** e **quando**: qui si pretende che quel *quando* sia adesso.

*(b)* **Vale per un gesto solo.** Non apre una finestra in cui tutto e'
permesso: si presenta insieme all'azione, e con l'azione finisce. Una
riautenticazione che valesse cinque minuti sarebbe una sessione dentro la
sessione, cioe' il problema che si voleva togliere.

*(c)* **La prova e' di chi la spende.** Il `SecondFactor` porta il
`credential_id`, e si verifica che quella credenziale sia **dell'operatore che
sta agendo**: senza, un secondo operatore presente nella stanza potrebbe
toccare la propria chiave e far passare l'azione di un altro.

*(d)* **Copre gli stessi poteri di S7, non di piu'.** Chiederla per leggere il
registro insegnerebbe a toccare la chiave per abitudine, e una conferma che si
da' senza guardare non conferma niente.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from .admin import REASON_REQUIRED, Operator, Power
from .admin_auth import SecondFactor
from .store import Store

#: Quanto vale una riautenticazione.
#:
#: **Due minuti**, come la prova dell'accesso e per la stessa ragione: fra il
#: tocco della chiave e l'azione non c'e' niente da fare se non farla. Non e'
#: una finestra di comodo — e' il margine perche' un gesto lento non fallisca.
STEP_UP_FRESHNESS = timedelta(minutes=2)

#: I poteri che pretendono di ritoccare la chiave (S7).
#:
#: **Gli stessi che pretendono un motivo**, e non e' una coincidenza: sono le
#: azioni che toccano il contenuto o l'account di qualcuno. Il motivo dice
#: *perche'*, lo step-up dice *chi, adesso* — le due meta' della stessa
#: domanda, e tenerle allineate evita che un elenco cresca senza l'altro.
STEP_UP_REQUIRED: frozenset[Power] = REASON_REQUIRED


class StepUpRequired(Exception):
    """Serve ritoccare la chiave, e non e' stato fatto (S7).

    Un tipo suo, distinto da `NotAuthorised`: qui il potere **c'e'** e quel che
    manca e' la presenza. Chi riceve questo errore deve sapere che tocca la
    chiave, non che ha sbagliato ruolo — e' l'unico caso in tutta la console in
    cui distinguere aiuta chi ha diritto piu' di quanto aiuti chi prova.
    """


def require_step_up(
    operator: Operator,
    power: Power,
    proof: SecondFactor | None,
    now: datetime,
) -> None:
    """La guardia della presenza. Passa in silenzio, o solleva.

    Si chiama **dopo** `authorise` e **subito prima** dell'azione: prima
    l'autorizzazione, poi la presenza, poi il danno. L'ordine non e'
    decorativo — chiedere la chiave a chi non ha il potere gli farebbe credere
    che gli manchi solo quella.
    """
    if power not in STEP_UP_REQUIRED:
        return

    if proof is None:
        raise StepUpRequired(f"serve ritoccare la chiave per: {power.value}")

    # **Nel futuro e' fabbricata a mano**, come per l'accesso (D366): se solo
    # il passato contasse, dichiarare un istante non ancora arrivato
    # renderebbe la freschezza aggirabile.
    eta = now - proof.verified_at
    if eta > STEP_UP_FRESHNESS or eta < timedelta(0):
        raise StepUpRequired(f"la prova non e' piu' fresca per: {power.value}")


def belongs_to(store: Store, proof: SecondFactor, operator: Operator) -> bool:
    """La prova e' di chi la sta spendendo? (*(c)*)

    Separata da `require_step_up` perche' quella non tocca il database e resta
    verificabile da sola; qui serve sapere di chi e' la credenziale.

    Il guasto da impedire: due operatori nella stessa stanza. Senza questo
    controllo, il secondo tocca la propria chiave e l'azione del primo passa —
    che e' la stessa persona sola travestita da due, cioe' quel che S6 evita
    dall'altro lato.
    """
    try:
        credential_id = bytes.fromhex(proof.credential_id)
    except ValueError:
        return False

    stored = store.passkey_by_id(credential_id)
    return stored is not None and stored.operator_id == operator.operator_id

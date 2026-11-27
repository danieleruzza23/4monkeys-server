"""Chi e' un'azienda, e quale (D454a).

**Gemello di `refuges.py`**, e per la stessa ragione: il tipo di account non
si chiede a chi entra, glielo si dice guardando un registro (D210, S1).

La differenza con i rifugi non e' nella forma ma nella portata. Un rifugio si
mostra a chi lo cerca; **un'azienda parla a ogni telefono** — quel che
pubblica finisce nell'indice pubblico della Vetrina, che scaricano tutti
(D454b). Per questo il registro e' l'unica prova, e non esiste nessun modo per
l'app di dichiararsi azienda da se': sarebbe la bacheca aperta che il prodotto
ha escluso (D237).
"""

from .store import Store
from .tags import tag_key


def registry(store: Store) -> dict[str, str]:
    """Quali tag sono di un'azienda, e di chi.

    Le chiavi sono i tag senza chiocciola, i valori l'indirizzo intestatario.
    Entrambi minuscoli: chi scrive `@MarchioX` da un telefono con la maiuscola
    automatica sta nominando lo stesso tag.
    """
    return store.company_registry()


def is_company_tag(tag: str, store: Store) -> bool:
    """Se questo tag e' riservato a un'azienda."""
    return tag_key(tag) in registry(store)


def company_tag_for_email(email: str, store: Store) -> str | None:
    """Il tag intestato a questa casella, se ce n'e' uno.

    E' il registro letto **dall'altro capo**, come `tag_for_email` per i
    rifugi: serve all'accesso, dove il tag non si sa ancora.

    Con la stessa casella intestataria di piu' tag vince il primo in ordine
    alfabetico, cosi' la risposta non dipende da come e' scritto il registro.
    Non e' un caso previsto — un marchio, una casella — ma sceglierne uno per
    sempre e' meglio che sceglierne uno a caso.
    """
    wanted = email.strip().lower()
    matches = sorted(tag for tag, owner in registry(store).items() if owner == wanted)
    return matches[0] if matches else None


def may_publish(tag: str, email: str, store: Store) -> bool:
    """Se [email] e' la casella che puo' pubblicare a nome di [tag].

    **Si chiede a ogni pubblicazione e non solo all'accesso** (S1): una
    sessione aperta quando il tag era intestato a questa casella resterebbe
    valida dopo che il marchio e' passato di mano, e pubblicherebbe a nome di
    chi non lo controlla piu'.
    """
    wanted = tag_key(tag)
    owner = registry(store).get(wanted)
    return owner is not None and owner == email.strip().lower()

"""I ruoli di una mail (spec ruoli 2026-11-17, sostituisce D196).

**Il ruolo attivo e' una scelta del telefono**; qui si dice solo quali ruoli
**spettano**, dai registri, a ogni richiesta (S1). Ogni ruolo ha il suo tag:
l'Utente il `@usertag`, il Rifugio e l'Azienda quello del loro registro.
"""

from __future__ import annotations

from dataclasses import dataclass

from .companies import company_tag_for_email, is_company_tag
from .refuges import is_refuge_tag, tag_for_email
from .refuges import registry as refuge_registry
from .store import Store, User
from .tags import tag_key


@dataclass(frozen=True)
class Role:
    role: str
    tag: str


def has_user_role(email: str, store: Store) -> bool:
    """Utente se in nessun registro, o se l'Admin ha acceso «Anche Utente»."""
    on = store.user_role_of(email)
    return on is None or on


def roles_of(user: User, store: Store) -> list[Role]:
    """I ruoli di [user], **in ordine fisso**: utente, rifugio, azienda."""
    found: list[Role] = []
    if has_user_role(user.email, store):
        found.append(Role("user", user.user_tag))
    refuge = tag_for_email(user.email, store)
    if refuge is not None:
        found.append(Role("refuge", refuge))
    company = company_tag_for_email(user.email, store)
    if company is not None:
        found.append(Role("company", company))
    return found


def refuge_user(tag: str, store: Store) -> User | None:
    """L'utente che **e'** il rifugio [tag]: dal registro alla mail, dalla
    mail all'utente. Non dal tag della persona, che e' un altro."""
    email = refuge_registry(store).get(tag_key(tag))
    return None if email is None else store.user_by_email(email)


def is_registry_tag(tag: str, store: Store) -> bool:
    """Un tag di rifugio o d'azienda: **non puo' essere un `@usertag`**."""
    return is_refuge_tag(tag, store) or is_company_tag(tag, store)


#: Rotte col gettone aperte **a ogni ruolo**. Tutte le altre rotte col gettone
#: vogliono il ruolo Utente: l'elenco e' positivo, e una rotta nuova nasce
#: chiusa a chi non e' Utente (fallisce chiuso). Le rotte senza gettone non
#: passano da qui.
ANY_ROLE_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/auth/logout"),
        ("GET", "/me"),
        ("DELETE", "/me"),
        # Uscire dalla Community non resta in ostaggio di un ruolo spento (R26).
        ("DELETE", "/community/profile"),
        ("GET", "/announcements"),
        ("GET", "/company/showcase"),
        ("PUT", "/company/showcase/categories/{category_id}"),
        ("DELETE", "/company/showcase/categories/{category_id}"),
        ("PUT", "/company/showcase/items/{item_id}"),
        ("DELETE", "/company/showcase/items/{item_id}"),
        ("GET", "/refuge/enquiries"),
        ("PUT", "/enquiries/{enquiry_id}"),
        ("POST", "/crowding"),
        # Le letture dell'affollamento servono anche al rifugio (D877): il
        # ruolo Utente lo controlla `require_crowding`.
        ("GET", "/crowding/count"),
        ("GET", "/crowding/month"),
        ("GET", "/crowding/wall"),
        ("GET", "/notifications"),
        ("GET", "/activities/{activity_id}/operations"),
        # Il telefono apre il web per ogni ruolo: il Rifugio da web (D415).
        # La Community dal browser resta da Utente (`community_caller`).
        ("PUT", "/me/web-pairing/{pairing_id}/device"),
        ("PUT", "/me/web-session"),
        ("DELETE", "/me/web-session"),
        ("GET", "/me/web-baton"),
        ("PUT", "/me/web-baton"),
        ("DELETE", "/me/web-baton"),
        # Piani e Target condivisi via server: anche un Rifugio ha i Target.
        ("POST", "/shares"),
    }
)

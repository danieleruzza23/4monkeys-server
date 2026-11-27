"""C5 (code review del 24.10): chiavi in base64 rotto sono un 422, non un 204 muto."""

from __future__ import annotations

import test_community_api as base
from test_community_api import CHIODO_PUB, RAGNO_PUB, bearer, enter, photo_keys

client = base.client
google = base.google
store = base.store
ragno = base.ragno
chiodo = base.chiodo


def _broken() -> dict[str, object]:
    body = photo_keys(RAGNO_PUB, CHIODO_PUB)
    body["keys"][0]["wrapped"] = "non e' base64!"  # type: ignore[index]
    return body


def test_le_chiavi_rotte_sono_un_422(client, ragno, chiodo):
    enter(client, ragno, public_key=RAGNO_PUB)
    enter(client, chiodo, public_key=CHIODO_PUB)

    got = client.put("/community/photo-keys/chiodo", headers=bearer(ragno), json=_broken())

    assert got.status_code == 422


def test_il_422_non_dice_se_il_tag_esiste(client, ragno):
    """Prima di cercare il destinatario (D80): stessa risposta per un tag inventato."""
    enter(client, ragno, public_key=RAGNO_PUB)

    got = client.put("/community/photo-keys/nessuno", headers=bearer(ragno), json=_broken())

    assert got.status_code == 422


def test_anche_col_like(client, ragno, chiodo):
    enter(client, ragno, public_key=RAGNO_PUB)
    enter(client, chiodo, public_key=CHIODO_PUB)

    got = client.put("/community/likes/chiodo", headers=bearer(ragno), json=_broken())

    assert got.status_code == 422


def test_le_chiavi_buone_restano_un_204(client, ragno, chiodo):
    enter(client, ragno, public_key=RAGNO_PUB)
    enter(client, chiodo, public_key=CHIODO_PUB)

    got = client.put(
        "/community/photo-keys/chiodo",
        headers=bearer(ragno),
        json=photo_keys(RAGNO_PUB, CHIODO_PUB),
    )

    assert got.status_code == 204

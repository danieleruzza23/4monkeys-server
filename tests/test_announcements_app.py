"""Gli avvisi della piattaforma dall'app (D725)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.admin import AdminRole, Operator
from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

CLIENT_ID = "123456.apps.googleusercontent.com"
NOW = datetime(2026, 11, 5, 9, 0, tzinfo=UTC)
OP = Operator(operator_id="op", role=AdminRole.admin, created_at=NOW)


class FakeGoogle:
    def verify(self, id_token: str) -> GoogleIdentity:
        if id_token != "tok":
            raise AuthError("token sconosciuto")
        return GoogleIdentity(
            email="a@example.com",
            email_verified=True,
            audience=CLIENT_ID,
            issuer="https://accounts.google.com",
            expires_at=NOW + timedelta(days=400),
        )


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


@pytest.fixture
def client(store: Store) -> TestClient:
    app = create_app(
        settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=True),
        store=store,
        verifier=FakeGoogle(),
        now=lambda: NOW,
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as created:
        yield created


@pytest.fixture
def gettone(client: TestClient) -> dict[str, str]:
    session = client.post("/auth/google", json={"id_token": "tok"}).json()
    return {"Authorization": f"Bearer {session['token']}"}


def _pubblica(store, announcement_id="a1", body="Ciao", image=None) -> dict:
    row = store.create_announcement(announcement_id=announcement_id, body_md=body, by="op", now=NOW)
    if image is not None:
        row = store.set_announcement_image(announcement_id, image=image, by=OP, now=NOW)
    return store.publish_announcement(
        announcement_id, content_sha256=row["content_sha256"], now=NOW
    )


def test_senza_gettone_e_401(client) -> None:
    assert client.get("/announcements").status_code == 401


def test_pubblicati_e_lapidi_dopo_il_cursore(client, store, gettone) -> None:
    _pubblica(store, "a1")
    _pubblica(store, "a2")
    store.withdraw_announcement("a1", now=NOW)

    tutti = client.get("/announcements", headers=gettone).json()
    assert [(r["id"], r["seq"], r["state"]) for r in tutti] == [
        ("a2", 2, "published"),
        ("a1", 3, "withdrawn"),
    ]
    assert tutti[1]["body_md"] is None
    assert client.get("/announcements", params={"after": 3}, headers=gettone).json() == []


def test_un_cursore_fuori_misura_e_422_non_500(client, gettone) -> None:
    # **Codex c13-L1**: `after=10**30` dava `OverflowError` dentro SQLite.
    for after in (10**30, -1):
        risposta = client.get("/announcements", params={"after": after}, headers=gettone)
        assert risposta.status_code == 422, after


def test_l_immagine_si_scarica_senza_gettone(client, store) -> None:
    row = _pubblica(store, image=b"\xff\xd8\xffjpeg")
    risposta = client.get(f"/announcements/images/{row['image_sha256']}")
    assert risposta.status_code == 200
    assert risposta.headers["content-type"] == "image/jpeg"
    assert risposta.content == b"\xff\xd8\xffjpeg"


def test_un_impronta_storta_e_404(client) -> None:
    assert client.get("/announcements/images/..%2F..%2Fdb").status_code == 404
    assert client.get("/announcements/images/" + "A" * 64).status_code == 404

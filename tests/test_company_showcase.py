"""Un'azienda pubblica in Vetrina dall'app (D832).

Quel che si prova **da fuori**, col gettone: chi non e' un'azienda non scrive,
un'azienda scrive solo nelle vetrine aperte dall'Admin e solo sulle righe sue,
e un'immagine prende il nome dai suoi byte.
"""

from __future__ import annotations

import hashlib
import sqlite3
from base64 import b64encode
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

CLIENT_ID = "123456.apps.googleusercontent.com"
NOW = datetime(2026, 11, 16, 10, 0, tzinfo=UTC)


def _picture(fmt: str, size: tuple[int, int] = (40, 30), *, exif: bool = False) -> bytes:
    out = BytesIO()
    image = Image.new("RGBA" if fmt == "PNG" else "RGB", size, (200, 30, 30, 255))
    extra: dict[str, object] = {}
    if exif:
        metadata = Image.Exif()
        metadata[0x010F] = "Fotocamera di prova"  # Make
        metadata.get_ifd(0x8825)[1] = "N"  # GPSLatitudeRef
        extra["exif"] = metadata.tobytes()
    image.save(out, format=fmt, **extra)
    return out.getvalue()


JPEG = _picture("JPEG", exif=True)
PNG = _picture("PNG")
#: Solo la firma: passa il primo controllo, non il disegno.
FAKE_JPEG = b"\xff\xd8\xff\xe0" + b"x" * 64


def _broken_crc(png: bytes) -> bytes:
    """Lo stesso PNG con un byte dei dati cambiato: il CRC non torna piu'."""
    at = png.index(b"IDAT") + 6
    return png[:at] + bytes([png[at] ^ 0xFF]) + png[at + 1 :]


def stored(images: Path) -> list[Path]:
    return sorted(images.iterdir()) if images.exists() else []


class FakeGoogle:
    def __init__(self) -> None:
        self.by_token: dict[str, GoogleIdentity] = {}

    def add(self, id_token: str, email: str) -> None:
        self.by_token[id_token] = GoogleIdentity(
            email=email,
            email_verified=True,
            audience=CLIENT_ID,
            issuer="https://accounts.google.com",
            expires_at=NOW + timedelta(days=400),
        )

    def verify(self, id_token: str) -> GoogleIdentity:
        identity = self.by_token.get(id_token)
        if identity is None:
            raise AuthError("token sconosciuto")
        return identity


@pytest.fixture
def store() -> Store:
    created = Store()
    created.verify_company(
        tag="alfa",
        email="alfa@example.com",
        name="Alfa Montagna",
        verified_by="op-1",
        now=NOW,
        kinds=["courses", "products"],
    )
    created.verify_company(
        tag="beta",
        email="beta@example.com",
        name="Beta",
        verified_by="op-1",
        now=NOW,
        kinds=["courses"],
    )
    created.publish_showcase_category(
        {"id": "admin-corsi", "kind": "courses", "label": "Alpinismo"}, by="op-1", now=NOW
    )
    yield created
    created.close()


@pytest.fixture
def images(tmp_path: Path) -> Path:
    return tmp_path / "vetrina"


@pytest.fixture
def client(store: Store, images: Path) -> TestClient:
    google = FakeGoogle()
    for email in ("alfa@example.com", "beta@example.com", "tizio@example.com"):
        google.add(f"id-{email}", email)
    app = create_app(
        settings=Settings(
            database_path=":memory:",
            google_client_id=CLIENT_ID,
            dev_mode=False,
            showcase_images_path=str(images),
        ),
        store=store,
        verifier=google,
        now=lambda: NOW,
    )
    return TestClient(app, client=("127.0.0.1", 50000))


def bearer(client: TestClient, email: str) -> dict[str, str]:
    session = client.post("/auth/google", json={"id_token": f"id-{email}"}).json()
    return {"Authorization": f"Bearer {session['token']}"}


def voce(**extra: object) -> dict[str, object]:
    body: dict[str, object] = {
        "kind": "courses",
        "category_id": "admin-corsi",
        "title": "Corso di ghiaccio",
        "link": "https://alfa.example.com/ghiaccio",
        "price": 18000,
    }
    body.update(extra)
    return body


def pubblici(client: TestClient) -> dict[str, dict[str, object]]:
    return {item["id"]: item for item in client.get("/showcase").json()["items"]}


class TestChiPuoScrivere:
    def test_senza_gettone_no(self, client: TestClient) -> None:
        assert client.put("/company/showcase/items/v1", json=voce()).status_code == 401

    def test_una_persona_no(self, client: TestClient) -> None:
        headers = bearer(client, "tizio@example.com")
        response = client.put("/company/showcase/items/v1", json=voce(), headers=headers)
        assert response.status_code == 403
        assert response.json()["detail"] == "not_a_company"

    def test_tolta_dal_registro_smette_subito(self, client: TestClient, store: Store) -> None:
        """**A ogni scrittura, non all'accesso** (S1): la sessione resta aperta."""
        headers = bearer(client, "alfa@example.com")
        store.unverify_company("alfa")
        response = client.put("/company/showcase/items/v1", json=voce(), headers=headers)
        assert response.status_code == 403

    def test_una_vetrina_non_aperta_dall_admin_no(self, client: TestClient) -> None:
        headers = bearer(client, "beta@example.com")
        response = client.put(
            "/company/showcase/categories/beta-prodotti",
            json={"kind": "products", "label": "Beta"},
            headers=headers,
        )
        assert response.status_code == 403
        assert response.json()["detail"] == "kind_not_allowed"

    def test_senza_vetrine_nel_registro_nessuna(self, client: TestClient, store: Store) -> None:
        """**Vuoto = nessuna** (D832e): il ripiego e' chiuso."""
        store.verify_company(
            tag="gamma", email="tizio@example.com", name="Gamma", verified_by="op-1", now=NOW
        )
        headers = bearer(client, "tizio@example.com")
        response = client.put("/company/showcase/items/v1", json=voce(), headers=headers)
        assert response.json()["detail"] == "kind_not_allowed"


class TestPubblicare:
    def test_la_voce_esce_nell_indice_con_l_azienda(self, client: TestClient) -> None:
        headers = bearer(client, "alfa@example.com")
        assert (
            client.put("/company/showcase/items/v1", json=voce(), headers=headers).status_code
            == 204
        )
        item = pubblici(client)["v1"]
        assert item["companyTag"] == "alfa"
        assert item["company"] == "Alfa Montagna"
        assert item["price"] == 18000

    def test_la_pastiglia_propria_e_le_sue_voci(self, client: TestClient) -> None:
        headers = bearer(client, "alfa@example.com")
        assert (
            client.put(
                "/company/showcase/categories/alfa-prodotti",
                json={"kind": "products", "label": "Alfa"},
                headers=headers,
            ).status_code
            == 204
        )
        response = client.put(
            "/company/showcase/items/p1",
            json=voce(kind="products", category_id="alfa-prodotti"),
            headers=headers,
        )
        assert response.status_code == 204
        mine = client.get("/company/showcase", headers=headers).json()
        assert mine["kinds"] == ["courses", "products"]
        assert [c["id"] for c in mine["categories"]] == ["alfa-prodotti"]
        assert [i["id"] for i in mine["items"]] == ["p1"]
        # L'indice dice di chi e' la pastiglia: l'app offre solo le proprie.
        index = client.get("/showcase").json()["categories"]
        assert {c["id"]: c["companyTag"] for c in index}["alfa-prodotti"] == "alfa"

    def test_un_link_storto_non_passa(self, client: TestClient) -> None:
        headers = bearer(client, "alfa@example.com")
        response = client.put(
            "/company/showcase/items/v1",
            json=voce(link="javascript://example.com/%0aalert(1)"),
            headers=headers,
        )
        assert response.status_code == 422

    def test_la_pastiglia_che_cambia_vetrina_spegne_le_voci(self, client: TestClient) -> None:
        """c16-L5: le voci di un'altra vetrina non restano nell'indice (D440a)."""
        headers = bearer(client, "alfa@example.com")
        client.put(
            "/company/showcase/categories/alfa-prodotti",
            json={"kind": "products", "label": "Alfa"},
            headers=headers,
        )
        client.put(
            "/company/showcase/items/p1",
            json=voce(kind="products", category_id="alfa-prodotti"),
            headers=headers,
        )
        assert "p1" in pubblici(client)
        client.put(
            "/company/showcase/categories/alfa-prodotti",
            json={"kind": "courses", "label": "Alfa"},
            headers=headers,
        )
        assert "p1" not in pubblici(client)
        # Tornata nella sua vetrina, la voce si ripubblica.
        client.put(
            "/company/showcase/categories/alfa-prodotti",
            json={"kind": "products", "label": "Alfa"},
            headers=headers,
        )
        response = client.put(
            "/company/showcase/items/p1",
            json=voce(kind="products", category_id="alfa-prodotti"),
            headers=headers,
        )
        assert response.status_code == 204
        assert "p1" in pubblici(client)

    def test_una_pastiglia_di_un_altra_vetrina_no(self, client: TestClient) -> None:
        headers = bearer(client, "alfa@example.com")
        response = client.put(
            "/company/showcase/items/v1", json=voce(kind="products"), headers=headers
        )
        assert response.json()["detail"] == "no_category"


class TestSoloLeRigheSue:
    def test_l_id_di_un_altra_azienda_si_rifiuta(self, client: TestClient, store: Store) -> None:
        alfa = bearer(client, "alfa@example.com")
        beta = bearer(client, "beta@example.com")
        client.put("/company/showcase/items/v1", json=voce(), headers=alfa)
        response = client.put("/company/showcase/items/v1", json=voce(title="Rubata"), headers=beta)
        assert response.status_code == 409
        assert pubblici(client)["v1"]["title"] == "Corso di ghiaccio"

    def test_l_id_di_una_voce_dell_admin_si_rifiuta(self, client: TestClient, store: Store) -> None:
        store.publish_showcase_item(
            {
                "id": "admin-1",
                "kind": "courses",
                "category_id": "admin-corsi",
                "title": "Dell'Admin",
                "link": "https://example.org",
            },
            by="op-1",
            now=NOW,
        )
        alfa = bearer(client, "alfa@example.com")
        assert (
            client.put("/company/showcase/items/admin-1", json=voce(), headers=alfa).status_code
            == 409
        )
        assert client.delete("/company/showcase/items/admin-1", headers=alfa).status_code == 404
        assert "admin-1" in pubblici(client)

    def test_la_pastiglia_dell_admin_non_si_riscrive(self, client: TestClient) -> None:
        alfa = bearer(client, "alfa@example.com")
        response = client.put(
            "/company/showcase/categories/admin-corsi",
            json={"kind": "courses", "label": "Mia"},
            headers=alfa,
        )
        assert response.status_code == 409

    def test_nella_pastiglia_di_un_altra_azienda_no(self, client: TestClient) -> None:
        alfa = bearer(client, "alfa@example.com")
        beta = bearer(client, "beta@example.com")
        client.put(
            "/company/showcase/categories/beta-corsi",
            json={"kind": "courses", "label": "Beta"},
            headers=beta,
        )
        response = client.put(
            "/company/showcase/items/v1", json=voce(category_id="beta-corsi"), headers=alfa
        )
        assert response.json()["detail"] == "no_category"

    def test_ritirare_spegne_e_ripubblicare_riaccende(self, client: TestClient) -> None:
        alfa = bearer(client, "alfa@example.com")
        client.put("/company/showcase/items/v1", json=voce(), headers=alfa)
        assert client.delete("/company/showcase/items/v1", headers=alfa).status_code == 204
        assert "v1" not in pubblici(client)
        mine = client.get("/company/showcase", headers=alfa).json()
        assert mine["items"][0]["enabled"] is False
        client.put("/company/showcase/items/v1", json=voce(), headers=alfa)
        assert "v1" in pubblici(client)


class TestLAdminConservaIlRitiro:
    """D832c: quel che spegne l'Admin, l'azienda non lo riaccende."""

    def test_una_voce_spenta_dall_admin_resta_spenta(
        self, client: TestClient, store: Store
    ) -> None:
        alfa = bearer(client, "alfa@example.com")
        client.put("/company/showcase/items/v1", json=voce(), headers=alfa)
        assert store.withdraw_showcase_item("v1")
        response = client.put("/company/showcase/items/v1", json=voce(), headers=alfa)
        assert response.status_code == 409
        assert response.json()["detail"] == "withdrawn"
        assert "v1" not in pubblici(client)

    def test_una_pastiglia_spenta_dall_admin_resta_spenta(
        self, client: TestClient, store: Store
    ) -> None:
        alfa = bearer(client, "alfa@example.com")
        body = {"kind": "products", "label": "Alfa"}
        client.put("/company/showcase/categories/alfa-p", json=body, headers=alfa)
        assert store.withdraw_showcase_category("alfa-p")
        response = client.put("/company/showcase/categories/alfa-p", json=body, headers=alfa)
        assert response.json()["detail"] == "withdrawn"

    def test_ritirare_la_pastiglia_spegne_anche_le_voci_dell_admin(
        self, client: TestClient, store: Store
    ) -> None:
        alfa = bearer(client, "alfa@example.com")
        body = {"kind": "products", "label": "Alfa"}
        client.put("/company/showcase/categories/alfa-p", json=body, headers=alfa)
        client.put(
            "/company/showcase/items/v1",
            json=voce(kind="products", category_id="alfa-p"),
            headers=alfa,
        )
        store.publish_showcase_item(
            {
                "id": "admin-1",
                "kind": "products",
                "category_id": "alfa-p",
                "title": "Dell'Admin",
                "link": "https://example.com/admin",
            },
            by="op-1",
            now=NOW,
        )
        assert client.delete("/company/showcase/categories/alfa-p", headers=alfa).status_code == 204
        accese = {row["id"]: bool(row["enabled"]) for row in store.company_showcase("alfa")[1]}
        assert accese["v1"] is False
        # **Il contenitore spento spegne il contenuto** (D440a).
        assert not store.showcase_item("admin-1")["enabled"]
        assert "admin-1" not in pubblici(client)

    def test_ritirata_dall_azienda_si_ripubblica(self, client: TestClient) -> None:
        alfa = bearer(client, "alfa@example.com")
        client.put("/company/showcase/items/v1", json=voce(), headers=alfa)
        client.delete("/company/showcase/items/v1", headers=alfa)
        assert (
            client.put("/company/showcase/items/v1", json=voce(), headers=alfa).status_code == 204
        )

    def test_riscritta_dalla_console_resta_dell_azienda(
        self, client: TestClient, store: Store
    ) -> None:
        """La console non manda `company_tag`: riscrivere non deve toglierlo."""
        alfa = bearer(client, "alfa@example.com")
        client.put("/company/showcase/items/v1", json=voce(), headers=alfa)
        row = store.showcase_item("v1")
        assert row is not None
        store.publish_showcase_item(
            {**row, "company_tag": None, "places": [], "title": "Corretto"}, by="op-1", now=NOW
        )
        assert pubblici(client)["v1"]["companyTag"] == "alfa"
        assert (
            client.put("/company/showcase/items/v1", json=voce(), headers=alfa).status_code == 204
        )

    def test_riaccesa_dalla_console_si_ripubblica(self, client: TestClient, store: Store) -> None:
        alfa = bearer(client, "alfa@example.com")
        client.put("/company/showcase/items/v1", json=voce(), headers=alfa)
        store.withdraw_showcase_item("v1")
        row = store.showcase_item("v1")
        assert row is not None
        store.publish_showcase_item({**row, "places": [], "enabled": True}, by="op-1", now=NOW)
        assert (
            client.put("/company/showcase/items/v1", json=voce(), headers=alfa).status_code == 204
        )


class TestId:
    def test_oltre_64_caratteri_no(self, client: TestClient) -> None:
        alfa = bearer(client, "alfa@example.com")
        response = client.put(f"/company/showcase/items/{'x' * 65}", json=voce(), headers=alfa)
        assert response.status_code == 422


class TestImmagini:
    def test_il_nome_e_l_impronta_della_copia(self, client: TestClient, images: Path) -> None:
        alfa = bearer(client, "alfa@example.com")
        body = voce(image_data=b64encode(JPEG).decode())
        assert client.put("/company/showcase/items/v1", json=body, headers=alfa).status_code == 204
        (written,) = stored(images)
        copy = written.read_bytes()
        digest = hashlib.sha256(copy).hexdigest()
        item = pubblici(client)["v1"]
        assert item["image"] == f"{digest}.jpg"
        assert item["imageSha256"] == digest
        assert client.get(f"/showcase/images/{digest}.jpg").content == copy

    def test_i_metadati_non_escono(self, client: TestClient, images: Path) -> None:
        """**Il GPS di chi ha scattato non va in Vetrina** (D832g)."""
        assert Image.open(BytesIO(JPEG)).getexif()  # precondizione
        alfa = bearer(client, "alfa@example.com")
        client.put(
            "/company/showcase/items/v1",
            json=voce(image_data=b64encode(JPEG).decode()),
            headers=alfa,
        )
        (written,) = stored(images)
        assert not Image.open(written).getexif()

    def test_il_png_diventa_jpeg(self, client: TestClient) -> None:
        alfa = bearer(client, "alfa@example.com")
        client.put(
            "/company/showcase/items/v1",
            json=voce(image_data=b64encode(PNG).decode()),
            headers=alfa,
        )
        assert pubblici(client)["v1"]["image"].endswith(".jpg")

    @pytest.mark.parametrize(
        "data",
        [
            pytest.param(
                b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
                id="svg",
            ),
            pytest.param(FAKE_JPEG, id="solo-la-firma"),
            pytest.param(_picture("PNG", (5000, 10)), id="lato-oltre-4096"),
            pytest.param(_broken_crc(_picture("PNG")), id="png-crc-rotto"),
        ],
    )
    def test_si_rifiuta_e_non_scrive(self, client: TestClient, images: Path, data: bytes) -> None:
        alfa = bearer(client, "alfa@example.com")
        response = client.put(
            "/company/showcase/items/v1",
            json=voce(image_data=b64encode(data).decode()),
            headers=alfa,
        )
        assert response.status_code == 422
        assert response.json()["detail"] == "bad_image"
        assert stored(images) == []

    def test_una_voce_rifiutata_non_lascia_file(self, client: TestClient, images: Path) -> None:
        beta = bearer(client, "beta@example.com")
        client.put("/company/showcase/items/v1", json=voce(), headers=beta)
        alfa = bearer(client, "alfa@example.com")
        response = client.put(
            "/company/showcase/items/v1",
            json=voce(image_data=b64encode(JPEG).decode()),
            headers=alfa,
        )
        assert response.json()["detail"] == "taken"
        response = client.put(
            "/company/showcase/items/v2",
            json=voce(category_id="assente", image_data=b64encode(JPEG).decode()),
            headers=alfa,
        )
        assert response.json()["detail"] == "no_category"
        assert stored(images) == []

    def test_ripubblicare_senza_byte_tiene_l_immagine(self, client: TestClient) -> None:
        alfa = bearer(client, "alfa@example.com")
        client.put(
            "/company/showcase/items/v1",
            json=voce(image_data=b64encode(JPEG).decode()),
            headers=alfa,
        )
        before = pubblici(client)["v1"]["imageSha256"]
        client.put("/company/showcase/items/v1", json=voce(title="Nuovo titolo"), headers=alfa)
        item = pubblici(client)["v1"]
        assert item["title"] == "Nuovo titolo"
        assert item["imageSha256"] == before
        client.put("/company/showcase/items/v1", json=voce(remove_image=True), headers=alfa)
        assert pubblici(client)["v1"]["image"] is None


class TestCampi:
    @pytest.mark.parametrize(
        "extra",
        [
            pytest.param({"places": ["x" * 201]}, id="luogo-lungo"),
            pytest.param({"year": 10000}, id="anno"),
            pytest.param({"position": 10**9}, id="posizione"),
        ],
    )
    def test_oltre_misura_si_rifiuta(self, client: TestClient, extra: dict[str, object]) -> None:
        alfa = bearer(client, "alfa@example.com")
        response = client.put("/company/showcase/items/v1", json=voce(**extra), headers=alfa)
        assert response.status_code == 422


class TestRegistro:
    def test_riassegnare_senza_vetrine_le_lascia(self, store: Store) -> None:
        """Il caricamento da file (D632) non porta `kinds`: non le chiude."""
        store.verify_company(
            tag="alfa", email="nuova@example.com", name="Alfa", verified_by="op-2", now=NOW
        )
        assert store.company_kinds("alfa") == {"courses", "products"}

    def test_le_colonne_arrivano_anche_ai_vecchi(self, tmp_path: Path) -> None:
        """**Doppia dichiarazione**: `CREATE TABLE` per i nuovi, `ALTER` per i vecchi."""
        percorso = str(tmp_path / "vecchio.sqlite")
        Store(percorso).close()
        with sqlite3.connect(percorso) as db:
            db.execute("ALTER TABLE showcase_categories DROP COLUMN company_tag")
            db.execute("ALTER TABLE showcase_categories DROP COLUMN admin_off")
            db.execute("ALTER TABLE showcase_items DROP COLUMN admin_off")
            # `DROP COLUMN` non regge il commento dopo l'ultima colonna: si
            # rifa' la tabella di prima con le sole colonne di allora.
            db.execute(
                "CREATE TABLE vecchia AS SELECT tag, email, name, verified_by, verified_at "
                "FROM company_registry"
            )
            db.execute("DROP TABLE company_registry")
            db.execute("ALTER TABLE vecchia RENAME TO company_registry")
        Store(percorso).close()
        with sqlite3.connect(percorso) as db:
            categories = {r[1] for r in db.execute("PRAGMA table_info(showcase_categories)")}
            registry = {r[1] for r in db.execute("PRAGMA table_info(company_registry)")}
        assert "company_tag" in categories
        assert "kinds" in registry
        assert "admin_off" in categories
        with sqlite3.connect(percorso) as db:
            items = {r[1] for r in db.execute("PRAGMA table_info(showcase_items)")}
        assert "admin_off" in items


class TestConfigurazioneDaAmbiente:
    """Il server vero chiama `create_app()` **senza** `settings`: si leggono
    dall'ambiente. Le fixture sopra le passano sempre, e cosi' una rotta che
    leggeva il parametro invece della configurazione risolta e' arrivata in
    produzione rispondendo 500 (D836)."""

    def test_immagine_pubblicata_e_servita(
        self,
        store: Store,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        images = tmp_path / "vetrina"
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("FOUR_MONKEYS_GOOGLE_CLIENT_ID", CLIENT_ID)
        monkeypatch.setenv("FOUR_MONKEYS_DB_PATH", ":memory:")
        monkeypatch.setenv("FOUR_MONKEYS_SHOWCASE_IMAGES_PATH", str(images))
        google = FakeGoogle()
        google.add("id-alfa@example.com", "alfa@example.com")
        client = TestClient(
            create_app(store=store, verifier=google, now=lambda: NOW),
            client=("127.0.0.1", 50000),
        )
        alfa = bearer(client, "alfa@example.com")
        body = voce(image_data=b64encode(JPEG).decode())
        assert client.put("/company/showcase/items/v1", json=body, headers=alfa).status_code == 204
        digest = client.get("/showcase").json()["items"][0]["imageSha256"]
        assert client.get(f"/showcase/images/{digest}.jpg").status_code == 200
        assert client.get("/showcase/images/assente.jpg").status_code == 404

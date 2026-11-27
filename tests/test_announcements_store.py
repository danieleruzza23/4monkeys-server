"""Il deposito degli avvisi (D725)."""

from __future__ import annotations

from datetime import UTC, datetime

from four_monkeys_api.admin import AdminRole, Operator
from four_monkeys_api.announcements import content_digest, problems_for
from four_monkeys_api.store import Store

NOW = datetime(2026, 11, 5, 9, 0, tzinfo=UTC)
OP = Operator(operator_id="op-1", role=AdminRole.admin, created_at=NOW)


def _draft(store: Store, body: str = "Ciao") -> dict:
    return store.create_announcement(announcement_id="a1", body_md=body, by="op-1", now=NOW)


def test_una_bozza_non_esce() -> None:
    store = Store()
    _draft(store)
    assert store.announcements_after(0) == []


def test_pubblicata_esce_con_seq() -> None:
    store = Store()
    draft = _draft(store)
    published = store.publish_announcement("a1", content_sha256=draft["content_sha256"], now=NOW)
    assert published is not None
    assert [(r["id"], r["seq"], r["state"]) for r in store.announcements_after(0)] == [
        ("a1", 1, "published")
    ]
    assert store.announcements_after(1) == []


def test_un_impronta_vecchia_non_pubblica() -> None:
    store = Store()
    draft = _draft(store)
    store.update_announcement("a1", body_md="Altro testo", by=OP, now=NOW)
    assert store.publish_announcement("a1", content_sha256=draft["content_sha256"], now=NOW) is None


def test_l_immagine_cambia_l_impronta() -> None:
    store = Store()
    draft = _draft(store)
    with_image = store.set_announcement_image("a1", image=b"\xff\xd8\xffjpeg", by=OP, now=NOW)
    assert with_image is not None
    assert with_image["content_sha256"] != draft["content_sha256"]
    assert with_image["content_sha256"] == content_digest("Ciao", with_image["image_sha256"])


def test_il_ritiro_lascia_una_lapide_senza_corpo() -> None:
    store = Store()
    draft = store.set_announcement_image(
        _draft(store)["id"], image=b"\xff\xd8\xffjpeg", by=OP, now=NOW
    )
    assert draft is not None
    store.publish_announcement("a1", content_sha256=draft["content_sha256"], now=NOW)
    sha = draft["image_sha256"]
    assert store.announcement_image(sha) == b"\xff\xd8\xffjpeg"

    gone = store.withdraw_announcement("a1", now=NOW)
    assert gone is not None
    rows = store.announcements_after(1)
    assert [(r["state"], r["body_md"], r["image_sha256"], r["seq"]) for r in rows] == [
        ("withdrawn", None, None, 2)
    ]
    assert store.announcement_image(sha) is None


def test_una_bozza_non_si_ritira_e_una_pubblicata_non_si_modifica() -> None:
    store = Store()
    draft = _draft(store)
    assert store.withdraw_announcement("a1", now=NOW) is None
    store.publish_announcement("a1", content_sha256=draft["content_sha256"], now=NOW)
    assert store.update_announcement("a1", body_md="x", by=OP, now=NOW) is None
    assert store.set_announcement_image("a1", image=b"x", by=OP, now=NOW) is None


def test_problems_for_vuole_l_immagine_se_il_testo_la_nomina() -> None:
    assert problems_for("Foto\n\n![](immagine)", has_image=False) == ["image_missing"]
    assert problems_for("Foto\n\n![](immagine)", has_image=True) == []

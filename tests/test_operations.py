"""Le regole di D70: chi puo' scrivere cosa, e la catena che rende visibile una
manomissione."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from four_monkeys_api.operations import (
    AUTHOR_ONLY,
    SELF_ONLY,
    Operation,
    OperationKind,
    Unauthorised,
    entry_digest,
    may_emit,
    require_may_emit,
    verify_chain,
)

AUTHOR = "user-autore"
MEMBER = "user-compagno"
STRANGER = "user-estraneo"
ACTIVITY = "activity-sigaro-dones"


def build(
    seq: int,
    *,
    kind: OperationKind = OperationKind.member_status_set,
    actor_id: str = MEMBER,
    prev_hash: str | None = None,
    payload: dict[str, object] | None = None,
) -> Operation:
    """Una riga del log gia' sigillata, come la scriverebbe il server."""
    created_at = datetime(2026, 7, 31, 8, 0, seq, tzinfo=UTC)
    op_id = f"op-{seq}"
    body = payload or {"stato": "in-parete"}
    return Operation(
        seq=seq,
        op_id=op_id,
        activity_id=ACTIVITY,
        actor_id=actor_id,
        kind=kind,
        payload=body,
        created_at=created_at,
        prev_hash=prev_hash,
        entry_hash=entry_digest(
            seq=seq,
            op_id=op_id,
            activity_id=ACTIVITY,
            actor_id=actor_id,
            kind=kind,
            payload=body,
            created_at=created_at,
            prev_hash=prev_hash,
        ),
    )


def chain(length: int) -> list[Operation]:
    operations: list[Operation] = []
    prev: str | None = None
    for seq in range(1, length + 1):
        operation = build(seq, prev_hash=prev)
        operations.append(operation)
        prev = operation.entry_hash
    return operations


class TestAuthorship:
    """La regola che rende sostenibile il log: la paternita' e' di chi crea."""

    @pytest.mark.parametrize("kind", sorted(AUTHOR_ONLY))
    def test_only_the_author_touches_the_plan(self, kind: OperationKind) -> None:
        assert may_emit(kind, actor_id=AUTHOR, author_id=AUTHOR)
        assert not may_emit(kind, actor_id=MEMBER, author_id=AUTHOR)
        assert not may_emit(kind, actor_id=STRANGER, author_id=AUTHOR)

    @pytest.mark.parametrize("kind", sorted(SELF_ONLY))
    def test_a_member_acts_on_themselves_only(self, kind: OperationKind) -> None:
        assert may_emit(kind, actor_id=MEMBER, author_id=AUTHOR, subject_id=MEMBER)
        assert not may_emit(kind, actor_id=MEMBER, author_id=AUTHOR, subject_id=STRANGER)

    @pytest.mark.parametrize("kind", sorted(SELF_ONLY))
    def test_not_even_the_author_acts_for_somebody_else(self, kind: OperationKind) -> None:
        # Se l'autore vuole togliere qualcuno revoca la condivisione. Cacciare
        # un membro dal telefono di un altro non e' una funzione richiesta, ed e'
        # un modo di perdere dati.
        assert not may_emit(kind, actor_id=AUTHOR, author_id=AUTHOR, subject_id=MEMBER)
        assert may_emit(kind, actor_id=AUTHOR, author_id=AUTHOR, subject_id=AUTHOR)

    @pytest.mark.parametrize("kind", sorted(SELF_ONLY))
    def test_without_a_subject_it_is_refused(self, kind: OperationKind) -> None:
        # "Su me stesso per definizione" sarebbe una scorciatoia comoda: un
        # payload a cui manca il soggetto passerebbe come se dicesse l'attore.
        assert not may_emit(kind, actor_id=MEMBER, author_id=AUTHOR, subject_id=None)

    def test_the_author_may_remove_somebody_else(self) -> None:
        # L'unica operazione che agisce su un altro (D139): la cordata la
        # compone l'autore pianificando, e disfarla e' lo stesso gesto. Prima
        # l'unica strada era revocare tutta la condivisione, cioe' cacciare
        # tutti per togliere uno.
        assert may_emit(
            OperationKind.member_revoked,
            actor_id=AUTHOR,
            author_id=AUTHOR,
            subject_id=MEMBER,
        )
        # Ma resta dell'autore: un membro non ne caccia un altro.
        assert not may_emit(
            OperationKind.member_revoked,
            actor_id=MEMBER,
            author_id=AUTHOR,
            subject_id=STRANGER,
        )

    @pytest.mark.parametrize("status", ["started", "returned"])
    def test_a_member_declares_departure_and_return(self, status: str) -> None:
        # L'eccezione a D70 (D144, allargata da D254): partenza e rientro sono
        # **fatti** che ha visto chiunque fosse in cordata, e servono proprio
        # quando il telefono di chi ha organizzato e' scarico.
        assert may_emit(
            OperationKind.activity_status_set,
            actor_id=MEMBER,
            author_id=AUTHOR,
            payload={"status": status},
        )

    @pytest.mark.parametrize("status", ["cancelled", "overdue"])
    def test_a_member_declares_nothing_else(self, status: str) -> None:
        # Annullare resta una **decisione** dell'autore, e il ritardo lo calcola
        # ogni dispositivo per conto suo (D19): non si dichiara, si scopre.
        # Oltre `overdue` non c'e' niente (D158).
        assert not may_emit(
            OperationKind.activity_status_set,
            actor_id=MEMBER,
            author_id=AUTHOR,
            payload={"status": status},
        )

    def test_the_author_still_declares_everything(self) -> None:
        assert may_emit(
            OperationKind.activity_status_set,
            actor_id=AUTHOR,
            author_id=AUTHOR,
            payload={"status": "started"},
        )

    def test_only_the_author_reports_a_position(self) -> None:
        # La posizione del Check GPS e' dell'autore (D207): sul telefono di un
        # compagno il ritardo scatta lo stesso, ma la posizione che manderebbe
        # sarebbe la **sua** — e chi guarda l'ha chiesta di chi e' partito.
        # E' l'unico dato di posizione che sale su questo server (S10).
        assert may_emit(
            OperationKind.position_reported,
            actor_id=AUTHOR,
            author_id=AUTHOR,
        )
        assert not may_emit(
            OperationKind.position_reported,
            actor_id=MEMBER,
            author_id=AUTHOR,
        )
        # E nemmeno chi era stato solo avvisato: legge e basta (D98).
        assert not may_emit(
            OperationKind.position_reported,
            actor_id=STRANGER,
            author_id=AUTHOR,
        )

    def test_every_kind_has_a_rule(self) -> None:
        # Un tipo nuovo che nessuno classifica deve rompere qui, non passare
        # permissivo il giorno che serve.
        assert AUTHOR_ONLY | SELF_ONLY == set(OperationKind)
        assert not AUTHOR_ONLY & SELF_ONLY

    def test_the_guard_says_who_and_what(self) -> None:
        with pytest.raises(Unauthorised) as raised:
            require_may_emit(OperationKind.plan_updated, actor_id=MEMBER, author_id=AUTHOR)

        assert raised.value.kind is OperationKind.plan_updated
        assert raised.value.actor_id == MEMBER


class TestChain:
    """La catena di S4: non impedisce di riscrivere, rende visibile di aver
    riscritto."""

    def test_an_untouched_log_verifies(self) -> None:
        assert verify_chain(chain(5)) is None

    def test_an_empty_log_verifies(self) -> None:
        assert verify_chain([]) is None

    def test_a_changed_payload_shows_up(self) -> None:
        operations = chain(5)
        # Qualcuno riscrive cosa aveva dichiarato il compagno.
        operations[2] = replace(operations[2], payload={"stato": "rientrato"})

        assert verify_chain(operations) == 2

    def test_a_removed_entry_shows_up(self) -> None:
        operations = chain(5)
        del operations[2]

        # La riga dopo il buco non aggancia piu' la precedente.
        assert verify_chain(operations) == 2

    def test_a_reordered_log_shows_up(self) -> None:
        operations = chain(5)
        operations[1], operations[2] = operations[2], operations[1]

        assert verify_chain(operations) == 1

    def test_a_forged_entry_hash_shows_up(self) -> None:
        operations = chain(3)
        operations[1] = replace(operations[1], entry_hash="0" * 64)

        assert verify_chain(operations) == 1

    def test_the_digest_does_not_depend_on_key_order(self) -> None:
        # Un'impronta che cambia con l'ordine in cui e' stato costruito un
        # dizionario non prova niente.
        common = {
            "seq": 1,
            "op_id": "op-1",
            "activity_id": ACTIVITY,
            "actor_id": AUTHOR,
            "kind": OperationKind.plan_updated,
            "created_at": datetime(2026, 7, 31, 8, 0, tzinfo=UTC),
            "prev_hash": None,
        }
        first = entry_digest(payload={"obiettivo": "Sigaro", "ripiego": "Cassin"}, **common)
        second = entry_digest(payload={"ripiego": "Cassin", "obiettivo": "Sigaro"}, **common)

        assert first == second

    def test_two_different_operations_do_not_share_a_digest(self) -> None:
        first = chain(1)[0]
        second = build(1, actor_id=STRANGER)

        assert first.entry_hash != second.entry_hash

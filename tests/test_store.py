"""Il canale con scadenza: sequenza, idempotenza, chi legge, e l'oblio."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from four_monkeys_api.operations import OperationKind, Unauthorised, verify_chain
from four_monkeys_api.store import DEFAULT_TTL, NotShared, Revoked, Store

AUTHOR = "user-autore"
MEMBER = "user-compagno"
STRANGER = "user-estraneo"
ACTIVITY = "activity-sigaro-dones"

NOW = datetime(2026, 7, 31, 8, 0, tzinfo=UTC)


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


@pytest.fixture
def shared(store: Store) -> Store:
    store.share(ACTIVITY, author_id=AUTHOR, now=NOW)
    return store


def plan(store: Store, *, op_id: str, at: datetime = NOW, actor_id: str = AUTHOR):
    return store.append(
        ACTIVITY,
        op_id=op_id,
        actor_id=actor_id,
        kind=OperationKind.plan_updated,
        payload={"obiettivo": "Sigaro Dones"},
        now=at,
    )


class TestSharing:
    def test_sharing_twice_renews_instead_of_duplicating(self, store: Store) -> None:
        first = store.share(ACTIVITY, author_id=AUTHOR, now=NOW)
        later = NOW + timedelta(days=10)
        second = store.share(ACTIVITY, author_id=AUTHOR, now=later)

        assert second.created_at == first.created_at
        assert second.expires_at == later + DEFAULT_TTL

    def test_resharing_does_not_hand_over_authorship(self, store: Store) -> None:
        store.share(ACTIVITY, author_id=AUTHOR, now=NOW)
        # La paternita' e' di chi ha creato (D70): un secondo share non e' il
        # modo di passarla, altrimenti il piano lo cambierebbe chiunque.
        store.share(ACTIVITY, author_id=STRANGER, now=NOW)

        assert store.shared(ACTIVITY).author_id == AUTHOR

    def test_appending_to_something_never_shared_is_refused(self, store: Store) -> None:
        with pytest.raises(NotShared):
            plan(store, op_id="op-1")


class TestSequence:
    def test_the_server_assigns_a_dense_sequence(self, shared: Store) -> None:
        for index in range(1, 4):
            assert plan(shared, op_id=f"op-{index}").seq == index

    def test_the_same_operation_pushed_twice_lands_once(self, shared: Store) -> None:
        first = plan(shared, op_id="op-1")
        # Rete che va e viene: la push ritentata e' il caso normale, e "niente
        # duplicati" e' nella DoD di F3 quanto "niente perdite".
        again = plan(shared, op_id="op-1")

        assert again.seq == first.seq
        assert again.entry_hash == first.entry_hash
        assert len(shared.since(ACTIVITY)) == 1

    def test_pulling_says_only_what_was_missed(self, shared: Store) -> None:
        plan(shared, op_id="op-1")
        plan(shared, op_id="op-2")
        plan(shared, op_id="op-3")

        assert [o.op_id for o in shared.since(ACTIVITY, after_seq=1)] == ["op-2", "op-3"]
        assert shared.since(ACTIVITY, after_seq=3) == []

    def test_the_stored_log_verifies(self, shared: Store) -> None:
        for index in range(1, 6):
            plan(shared, op_id=f"op-{index}", at=NOW + timedelta(minutes=index))

        assert verify_chain(shared.since(ACTIVITY)) is None


class TestAuthorisation:
    def test_a_member_cannot_change_the_plan(self, shared: Store) -> None:
        with pytest.raises(Unauthorised):
            plan(shared, op_id="op-1", actor_id=MEMBER)

        assert shared.since(ACTIVITY) == []

    def test_a_member_declares_their_own_status(self, shared: Store) -> None:
        shared.append(
            ACTIVITY,
            op_id="op-1",
            actor_id=MEMBER,
            kind=OperationKind.member_status_set,
            payload={"stato": "in-parete"},
            now=NOW,
            subject_id=MEMBER,
        )

        assert shared.since(ACTIVITY)[0].actor_id == MEMBER

    def test_a_member_cannot_declare_for_somebody_else(self, shared: Store) -> None:
        with pytest.raises(Unauthorised):
            shared.append(
                ACTIVITY,
                op_id="op-1",
                actor_id=MEMBER,
                kind=OperationKind.member_status_set,
                payload={"stato": "rientrato"},
                now=NOW,
                subject_id=STRANGER,
            )


class TestWhoReads:
    def test_the_author_reads(self, shared: Store) -> None:
        assert shared.is_participant(ACTIVITY, AUTHOR)

    def test_a_stranger_does_not(self, shared: Store) -> None:
        assert not shared.is_participant(ACTIVITY, STRANGER)

    def test_an_invited_one_does(self, shared: Store) -> None:
        shared.append(
            ACTIVITY,
            op_id="op-1",
            actor_id=AUTHOR,
            kind=OperationKind.member_invited,
            payload={"userTag": "compagno"},
            now=NOW,
            subject_id=MEMBER,
        )

        assert shared.is_participant(ACTIVITY, MEMBER)

    def test_whoever_left_stops_reading(self, shared: Store) -> None:
        shared.append(
            ACTIVITY,
            op_id="op-1",
            actor_id=AUTHOR,
            kind=OperationKind.member_invited,
            payload={},
            now=NOW,
            subject_id=MEMBER,
        )
        shared.append(
            ACTIVITY,
            op_id="op-2",
            actor_id=MEMBER,
            kind=OperationKind.member_left,
            payload={},
            now=NOW,
            subject_id=MEMBER,
        )

        # Sapere cosa fa oggi una cordata a cui non appartieni piu' non e' una
        # cosa da concedere per inerzia.
        assert not shared.is_participant(ACTIVITY, MEMBER)

    def test_nobody_reads_something_never_shared(self, store: Store) -> None:
        assert not store.is_participant(ACTIVITY, AUTHOR)


class TestExpiry:
    def test_revoking_closes_the_channel(self, shared: Store) -> None:
        shared.append(
            ACTIVITY,
            op_id="op-1",
            actor_id=AUTHOR,
            kind=OperationKind.activity_revoked,
            payload={},
            now=NOW,
        )

        with pytest.raises(Revoked):
            plan(shared, op_id="op-2")

    def test_an_expired_share_stops_accepting(self, shared: Store) -> None:
        with pytest.raises(Revoked):
            plan(shared, op_id="op-1", at=NOW + DEFAULT_TTL + timedelta(seconds=1))

    def test_forgetting_is_the_point_not_the_housekeeping(self, shared: Store) -> None:
        plan(shared, op_id="op-1")

        assert shared.purge_expired(NOW + timedelta(days=1)) == 0
        assert shared.shared(ACTIVITY) is not None

        # Un canale che non dimentica e' un archivio, e questo prodotto ha
        # promesso di non averne uno (ADR 0002).
        assert shared.purge_expired(NOW + DEFAULT_TTL + timedelta(seconds=1)) == 1
        assert shared.shared(ACTIVITY) is None
        assert shared.since(ACTIVITY) == []

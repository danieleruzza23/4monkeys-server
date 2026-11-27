"""Il registro di S4: cosa la catena mostra, e cosa il registro non contiene.

I quattro guasti che una catena esiste per prendere si iniettano, non si
ragionano: riga cambiata, riga tolta, righe scambiate, impronta rifatta a mano.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

from four_monkeys_api.admin import AdminRole, Power
from four_monkeys_api.audit import AuditEntry, entry_digest, verify_chain
from four_monkeys_api.store import Store

NOW = datetime(2026, 8, 31, 9, 0, tzinfo=UTC)
OPERATOR = "op-admin"


def build(
    seq: int,
    *,
    power: Power = Power.audit_read,
    subject_id: str | None = None,
    reason: str | None = None,
    allowed: bool = True,
    prev_hash: str | None = None,
) -> AuditEntry:
    """Una riga gia' sigillata, come la scriverebbe il server."""
    created_at = NOW + timedelta(seconds=seq)
    return AuditEntry(
        seq=seq,
        operator_id=OPERATOR,
        role=AdminRole.admin,
        power=power,
        subject_id=subject_id,
        reason=reason,
        allowed=allowed,
        created_at=created_at,
        prev_hash=prev_hash,
        entry_hash=entry_digest(
            seq=seq,
            operator_id=OPERATOR,
            role=AdminRole.admin,
            power=power,
            subject_id=subject_id,
            reason=reason,
            allowed=allowed,
            created_at=created_at,
            prev_hash=prev_hash,
        ),
    )


def chain(length: int) -> list[AuditEntry]:
    entries: list[AuditEntry] = []
    prev: str | None = None
    for seq in range(1, length + 1):
        entry = build(seq, prev_hash=prev)
        entries.append(entry)
        prev = entry.entry_hash
    return entries


class TestTheChain:
    """Quel che la catena rende visibile — e nient'altro."""

    def test_an_untouched_log_verifies(self) -> None:
        assert verify_chain(chain(5)) is None

    def test_an_empty_log_verifies(self) -> None:
        """Un registro vuoto e' integro.

        Non e' un cavillo: al primo avvio la console deve poter dire «niente e'
        successo» invece di «il registro non torna».
        """
        assert verify_chain([]) is None

    def test_a_changed_entry_shows_up(self) -> None:
        """Il motivo riscritto dopo il fatto.

        E' la manomissione piu' probabile di tutte: l'azione e' avvenuta, e
        qualcuno cambia il perche'.
        """
        entries = chain(5)
        entries[2] = replace(entries[2], reason="un motivo migliore")

        assert verify_chain(entries) == 2

    def test_a_removed_entry_shows_up(self) -> None:
        entries = chain(5)
        del entries[2]

        assert verify_chain(entries) == 2

    def test_a_reordered_log_shows_up(self) -> None:
        entries = chain(5)
        entries[1], entries[2] = entries[2], entries[1]

        assert verify_chain(entries) == 1

    def test_a_forged_entry_hash_shows_up(self) -> None:
        """Chi cambia una riga e ne rifa' l'impronta rompe la successiva."""
        entries = chain(5)
        tampered = replace(entries[2], reason="altro")
        entries[2] = replace(
            tampered,
            entry_hash=entry_digest(
                seq=tampered.seq,
                operator_id=tampered.operator_id,
                role=tampered.role,
                power=tampered.power,
                subject_id=tampered.subject_id,
                reason=tampered.reason,
                allowed=tampered.allowed,
                created_at=tampered.created_at,
                prev_hash=tampered.prev_hash,
            ),
        )

        assert verify_chain(entries) == 3

    def test_a_refusal_turned_into_a_success_shows_up(self) -> None:
        """`allowed` e' dentro l'impronta.

        Se non lo fosse, il gesto piu' utile a chi ha abusato — trasformare i
        propri tentativi rifiutati in azioni legittime — non lascerebbe segno.
        """
        entries = chain(5)
        entries[1] = replace(entries[1], allowed=False)

        assert verify_chain(entries) == 1

    def test_two_different_actions_do_not_share_a_digest(self) -> None:
        uno = build(1, power=Power.account_delete)
        due = build(1, power=Power.roles_assign)

        assert uno.entry_hash != due.entry_hash

    def test_the_two_logs_do_not_share_a_domain(self) -> None:
        """Una riga non si sposta dal log delle cordate a questo.

        I due registri usano la stessa tecnica: se condividessero il prefisso di
        dominio, un'impronta calcolata per l'uno varrebbe nell'altro.
        """
        from four_monkeys_api import audit, operations

        assert audit._CHAIN_DOMAIN != operations._CHAIN_DOMAIN


class TestWhatTheStoreWrites:
    """Il registro come lo tiene il database."""

    def test_the_first_entry_has_no_previous(self) -> None:
        store = Store()
        entry = store.append_audit(
            operator_id=OPERATOR,
            role=AdminRole.admin,
            power=Power.audit_read,
            subject_id=None,
            reason=None,
            allowed=True,
            now=NOW,
        )

        assert entry.seq == 1
        assert entry.prev_hash is None

    def test_entries_chain_to_each_other(self) -> None:
        store = Store()
        for index in range(4):
            store.append_audit(
                operator_id=OPERATOR,
                role=AdminRole.admin,
                power=Power.audit_read,
                subject_id=None,
                reason=None,
                allowed=True,
                now=NOW + timedelta(seconds=index),
            )

        written = store.audit_entries()

        assert [entry.seq for entry in written] == [1, 2, 3, 4]
        assert verify_chain(written) is None

    def test_a_refusal_is_written_too(self) -> None:
        """Il tentativo rifiutato **entra nel registro**.

        Un log dei soli successi tace proprio su chi stava provando ad andare
        dove non doveva: e' il primo segno che un account e' di qualcun altro.
        """
        store = Store()
        store.append_audit(
            operator_id="op-moderator",
            role=AdminRole.moderator,
            power=Power.account_delete,
            subject_id="user-qualcuno",
            reason=None,
            allowed=False,
            now=NOW,
        )

        written = store.audit_entries()

        assert len(written) == 1
        assert written[0].allowed is False

    def test_the_subject_survives_the_person(self) -> None:
        """`subject_id` non e' una foreign key, e la riga resta.

        Se lo fosse, cancellare la vittima cancellerebbe la prova: l'unico modo
        per far sparire un abuso dal registro sarebbe commetterne un secondo.
        """
        store = Store()
        store.append_audit(
            operator_id=OPERATOR,
            role=AdminRole.admin,
            power=Power.account_delete,
            subject_id="user-mai-esistito",
            reason="richiesta art. 17",
            allowed=True,
            now=NOW,
        )

        assert store.audit_entries()[0].subject_id == "user-mai-esistito"

    def test_the_log_comes_back_in_order(self) -> None:
        """Crescente, perche' la catena si verifica dal principio."""
        store = Store()
        for index in range(3):
            store.append_audit(
                operator_id=OPERATOR,
                role=AdminRole.admin,
                power=Power.audit_read,
                subject_id=None,
                reason=None,
                allowed=True,
                now=NOW + timedelta(seconds=index),
            )

        assert [entry.seq for entry in store.audit_entries(since_seq=1)] == [2, 3]

    def test_no_column_carries_user_content(self) -> None:
        """Il registro dice **su chi**, mai **cosa c'era scritto**.

        Un audit che copia il contenuto ne diventa una seconda copia,
        permanente, dove nessuna scadenza arriva. Il guasto da impedire e' la
        colonna aggiunta domani «per comodita' di chi legge».
        """
        store = Store()
        with store._read() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(audit_log)")}

        assert columns == {
            "seq",
            "operator_id",
            "role",
            "power",
            "subject_id",
            "reason",
            "allowed",
            "created_at",
            "prev_hash",
            "entry_hash",
        }

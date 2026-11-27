"""La guardia della presenza, da sola (D369, chiude S7).

`authorise` chiede **hai il potere**; questa chiede **sei ancora tu**. Sono due
domande diverse, e questi test provano che restino diverse: un ruolo verificato
non prova una presenza, e una presenza non concede un potere.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from four_monkeys_api.admin import REASON_REQUIRED, AdminRole, Operator, Power
from four_monkeys_api.admin_auth import SecondFactor
from four_monkeys_api.step_up import (
    STEP_UP_FRESHNESS,
    STEP_UP_REQUIRED,
    StepUpRequired,
    belongs_to,
    require_step_up,
)
from four_monkeys_api.store import Store

NOW = datetime(2026, 8, 31, 9, 0, tzinfo=UTC)
ADMIN = Operator(operator_id="op-1", role=AdminRole.admin, created_at=NOW)


def prova(now: datetime = NOW, credential_id: str = "0102") -> SecondFactor:
    return SecondFactor(credential_id=credential_id, verified_at=now)


class TestWhichPowersAskForIt:
    """Non tutte, e il confine e' scritto."""

    def test_it_covers_the_same_powers_as_the_reason(self) -> None:
        """**Le due meta' della stessa domanda.**

        Il motivo dice *perche'*, lo step-up dice *chi, adesso*. Tenerli
        allineati evita che un elenco cresca senza l'altro — e una divergenza
        fra i due sarebbe un'azione distruttiva che chiede il perche' e non chi.
        """
        assert STEP_UP_REQUIRED == REASON_REQUIRED

    def test_reading_the_log_does_not_ask_for_it(self) -> None:
        """Chiederla sempre insegnerebbe a toccare la chiave per abitudine.

        Una conferma che si da' senza guardare non conferma niente.
        """
        require_step_up(ADMIN, Power.audit_read, None, NOW)

    def test_a_destructive_power_asks_for_it(self) -> None:
        with pytest.raises(StepUpRequired):
            require_step_up(ADMIN, Power.account_delete, None, NOW)


class TestTheProofMustBeNow:
    def test_a_fresh_touch_passes(self) -> None:
        require_step_up(ADMIN, Power.account_delete, prova(NOW), NOW)

    def test_a_stale_touch_does_not(self) -> None:
        with pytest.raises(StepUpRequired):
            require_step_up(
                ADMIN,
                Power.account_delete,
                prova(NOW),
                NOW + STEP_UP_FRESHNESS + timedelta(seconds=1),
            )

    def test_a_touch_from_the_future_does_not(self) -> None:
        """Nel futuro vuol dire fabbricata a mano.

        Se solo il passato contasse, dichiarare un istante non ancora arrivato
        renderebbe la freschezza aggirabile.
        """
        with pytest.raises(StepUpRequired):
            require_step_up(ADMIN, Power.account_delete, prova(NOW + timedelta(hours=1)), NOW)


class TestTheProofIsOfWhoActs:
    """*(c)*: due operatori nella stessa stanza."""

    def test_a_key_of_the_operator_counts(self) -> None:
        store = Store()
        store.create_operator(
            operator_id="op-1", email="uno@example.org", role=AdminRole.admin, now=NOW
        )
        store.create_passkey(
            credential_id=b"\x01\x02",
            operator_id="op-1",
            public_key=b"\x0a",
            sign_count=0,
            device_type="single_device",
            now=NOW,
        )

        assert belongs_to(store, prova(), ADMIN) is True

    def test_a_key_of_somebody_else_does_not(self) -> None:
        store = Store()
        for operator_id in ("op-1", "op-2"):
            store.create_operator(
                operator_id=operator_id,
                email=f"{operator_id}@example.org",
                role=AdminRole.admin,
                now=NOW,
            )
        store.create_passkey(
            credential_id=b"\x01\x02",
            operator_id="op-2",
            public_key=b"\x0a",
            sign_count=0,
            device_type="single_device",
            now=NOW,
        )

        assert belongs_to(store, prova(), ADMIN) is False

    def test_a_credential_that_does_not_exist_does_not(self) -> None:
        assert belongs_to(Store(), prova(), ADMIN) is False

    def test_a_malformed_credential_id_does_not(self) -> None:
        """Quel che non e' esadecimale non e' un'impronta.

        Un `ValueError` che sfuggisse da qui diventerebbe un errore 500 su un
        percorso di sicurezza, cioe' un modo di sapere che il campo si legge.
        """
        assert belongs_to(Store(), prova(credential_id="non-esadecimale"), ADMIN) is False


class TestItIsNotAuthorisation:
    def test_a_presence_does_not_grant_a_power(self) -> None:
        """La chiave toccata non aggiunge niente a chi non poteva.

        `require_step_up` non guarda il ruolo: se lo facesse, i due controlli
        diventerebbero uno e nessuno saprebbe piu' quale ha risposto.
        """
        moderatore = Operator(operator_id="op-mod", role=AdminRole.moderator, created_at=NOW)

        # Passa, e non vuol dire che possa cancellare un account: quello lo
        # dice `authorise`, che si chiama prima.
        require_step_up(moderatore, Power.account_delete, prova(NOW), NOW)

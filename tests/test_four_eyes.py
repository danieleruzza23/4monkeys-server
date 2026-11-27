"""Quel che nessuno fa da solo, provato dal lato di chi prova ad aggirarlo (D368).

I quattro occhi non si provano vedendo due persone fare la cosa giusta: si
provano vedendo **fallire** chi cerca di essere due da solo, chi si fa firmare
da un passante, e chi spende un'autorizzazione su un bersaglio diverso.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from four_monkeys_api.admin import (
    APPROVAL_TTL,
    AdminRole,
    NotAuthorised,
    Power,
    ReasonRequired,
)
from four_monkeys_api.admin_auth import SecondFactor
from four_monkeys_api.audit import verify_chain
from four_monkeys_api.four_eyes import (
    ALONE_MARK,
    PROPOSAL_TTL,
    FourEyes,
    FourEyesError,
    announcement_action,
)
from four_monkeys_api.step_up import STEP_UP_FRESHNESS, StepUpRequired
from four_monkeys_api.store import Store

NOW = datetime(2026, 8, 31, 9, 0, tzinfo=UTC)
MOTIVO = "richiesta art. 17 del 2026-08-30"
BERSAGLIO = "user-da-cancellare"


@pytest.fixture
def store() -> Store:
    return Store()


@pytest.fixture
def quattro(store: Store) -> FourEyes:
    return FourEyes(store)


def con_chiave(store: Store, operator_id: str, role: AdminRole):
    """Un operatore **con la sua passkey**: senza, non puo' ritoccarla (D369)."""
    operator = store.create_operator(
        operator_id=operator_id, email=f"{operator_id}@example.org", role=role, now=NOW
    )
    store.create_passkey(
        credential_id=operator_id.encode(),
        operator_id=operator_id,
        public_key=b"",
        sign_count=0,
        device_type="single_device",
        now=NOW,
    )
    return operator


def prova(chi, now: datetime = NOW) -> SecondFactor:
    """La chiave appena toccata da quell'operatore."""
    return SecondFactor(credential_id=chi.operator_id.encode().hex(), verified_at=now)


@pytest.fixture
def prima(store: Store):
    return con_chiave(store, "op-1", AdminRole.admin)


@pytest.fixture
def seconda(store: Store):
    return con_chiave(store, "op-2", AdminRole.admin)


@pytest.fixture
def moderatore(store: Store):
    return con_chiave(store, "op-mod", AdminRole.moderator)


def proposta(quattro: FourEyes, chi, now: datetime = NOW):
    return quattro.propose(
        chi,
        Power.account_delete,
        subject_id=BERSAGLIO,
        reason=MOTIVO,
        proof=prova(chi, now),
        now=now,
    )


class TestNobodyIsTwoPeople:
    """La regola per cui questo modulo esiste."""

    def test_the_proposer_cannot_approve(self, quattro: FourEyes, prima, seconda) -> None:
        """**Un Admin con tutti i poteri resta una persona sola.**

        S6 non conta i poteri: conta le teste. Se chi propone potesse
        approvare, i quattro occhi sarebbero due guardati due volte. Con un
        secondo operatore in servizio non c'e' eccezione (D564).
        """
        p = proposta(quattro, prima)

        with pytest.raises(FourEyesError):
            quattro.approve(prima, p.proposal_id, proof=prova(prima, NOW), now=NOW)

    def test_a_second_admin_approves(self, quattro: FourEyes, prima, seconda) -> None:
        p = proposta(quattro, prima)

        approvata = quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)

        assert approvata.approved_by == seconda.operator_id
        assert approvata.is_approved(NOW)

    def test_the_approver_must_hold_the_power(self, quattro: FourEyes, prima, moderatore) -> None:
        """**Un secondo che non saprebbe farlo non e' un controllo: e' una firma.**

        Se un Moderator potesse approvare una cancellazione, i quattro occhi
        diventerebbero due piu' un passante.
        """
        p = proposta(quattro, prima)

        with pytest.raises(FourEyesError):
            quattro.approve(moderatore, p.proposal_id, proof=prova(moderatore, NOW), now=NOW)

    def test_the_proposer_must_hold_the_power_too(self, quattro: FourEyes, moderatore) -> None:
        """Proporre non aggira il ruolo.

        Altrimenti un Moderator proporrebbe, e un Admin distratto firmerebbe.
        """
        with pytest.raises(NotAuthorised):
            proposta(quattro, moderatore)


class TestTheSoleOperator:
    """Da soli si puo', ma resta scritto che era da soli (D564)."""

    def test_the_only_operator_approves_their_own(
        self, quattro: FourEyes, store: Store, prima
    ) -> None:
        p = proposta(quattro, prima)

        approvata = quattro.approve(prima, p.proposal_id, proof=prova(prima, NOW), now=NOW)

        assert approvata.approved_by == prima.operator_id
        assert approvata.alone
        assert approvata.is_approved(NOW)
        # Una riga sua nel registro: si legge a posteriori che mancava il
        # secondo, e la catena resta intera.
        ultima = store.audit_entries()[-1]
        assert ultima.allowed
        assert ultima.reason.startswith(ALONE_MARK)
        assert verify_chain(store.audit_entries()) is None

    def test_a_moderator_in_service_is_a_second(self, quattro: FourEyes, prima, moderatore) -> None:
        """Conta chi c'e', non chi potrebbe approvare: un Moderator in servizio
        chiude l'eccezione anche se questa proposta non puo' firmarla."""
        p = proposta(quattro, prima)

        with pytest.raises(FourEyesError):
            quattro.approve(prima, p.proposal_id, proof=prova(prima, NOW), now=NOW)

    def test_a_revoked_operator_does_not_count(
        self, quattro: FourEyes, store: Store, prima, seconda
    ) -> None:
        store.revoke_operator(operator_id=seconda.operator_id, now=NOW)
        p = proposta(quattro, prima)

        approvata = quattro.approve(prima, p.proposal_id, proof=prova(prima, NOW), now=NOW)

        assert approvata.alone

    def test_the_rule_is_in_the_where(
        self, quattro: FourEyes, store: Store, prima, seconda
    ) -> None:
        """Il controllo in Python registra; a garantire e' la `WHERE`."""
        p = proposta(quattro, prima)

        assert (
            store.approve_proposal(
                proposal_id=p.proposal_id, approved_by=prima.operator_id, now=NOW
            )
            is None
        )

    def test_a_second_approval_is_not_alone(self, quattro: FourEyes, prima, seconda) -> None:
        p = proposta(quattro, prima)

        approvata = quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)

        assert not approvata.alone


class TestWhatIsBeingApproved:
    """Si approva **quel** gesto su **quel** bersaglio."""

    def test_an_approval_does_not_move_to_another_subject(
        self, quattro: FourEyes, prima, seconda
    ) -> None:
        """**Il guasto peggiore di tutti.**

        Senza il confronto, si farebbe approvare la cancellazione di un account
        di prova per poi spendere l'approvazione su quello vero.
        """
        p = proposta(quattro, prima)
        quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)

        with pytest.raises(FourEyesError):
            quattro.spend(
                prima, p.proposal_id, Power.account_delete, subject_id="un-altro", now=NOW
            )

    def test_an_approval_does_not_move_to_another_power(
        self, quattro: FourEyes, prima, seconda
    ) -> None:
        p = proposta(quattro, prima)
        quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)

        with pytest.raises(FourEyesError):
            quattro.spend(prima, p.proposal_id, Power.roles_assign, subject_id=BERSAGLIO, now=NOW)

    def test_a_proposal_without_a_subject_is_refused(self, quattro: FourEyes, prima) -> None:
        """Un bersaglio vuoto renderebbe l'approvazione spendibile su chiunque."""
        with pytest.raises(ValueError):
            quattro.propose(
                prima,
                Power.account_delete,
                subject_id="  ",
                reason=MOTIVO,
                proof=prova(prima),
                now=NOW,
            )

    def test_a_proposal_without_a_reason_is_refused(self, quattro: FourEyes, prima) -> None:
        """S7 vale anche qui: senza motivo non si propone."""
        with pytest.raises(ReasonRequired):
            quattro.propose(
                prima,
                Power.account_delete,
                subject_id=BERSAGLIO,
                reason="   ",
                proof=prova(prima),
                now=NOW,
            )

    def test_a_power_that_does_not_need_four_eyes_is_a_programming_error(
        self, quattro: FourEyes, prima
    ) -> None:
        """Chi costruisce la cerimonia dove non serve ha sbagliato, non e' un rifiuto."""
        with pytest.raises(ValueError):
            quattro.propose(
                prima,
                Power.audit_read,
                subject_id=BERSAGLIO,
                reason=MOTIVO,
                proof=prova(prima),
                now=NOW,
            )


class TestItIsSpentOnce:
    """Un'autorizzazione non e' un lasciapassare."""

    def test_spending_works_once(self, quattro: FourEyes, prima, seconda) -> None:
        p = proposta(quattro, prima)
        quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)

        spesa = quattro.spend(
            prima, p.proposal_id, Power.account_delete, subject_id=BERSAGLIO, now=NOW
        )

        assert spesa.used_at == NOW

    def test_spending_twice_does_not(self, quattro: FourEyes, prima, seconda) -> None:
        """**Chi ne ottiene una per cancellare un account non ne cancella dieci.**"""
        p = proposta(quattro, prima)
        quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)
        quattro.spend(prima, p.proposal_id, Power.account_delete, subject_id=BERSAGLIO, now=NOW)

        with pytest.raises(FourEyesError):
            quattro.spend(prima, p.proposal_id, Power.account_delete, subject_id=BERSAGLIO, now=NOW)

    def test_an_unapproved_proposal_cannot_be_spent(self, quattro: FourEyes, prima) -> None:
        """Proporre non e' approvare, nemmeno per chi ha il potere."""
        p = proposta(quattro, prima)

        with pytest.raises(FourEyesError):
            quattro.spend(prima, p.proposal_id, Power.account_delete, subject_id=BERSAGLIO, now=NOW)

    def test_a_spent_proposal_cannot_be_approved_again(
        self, quattro: FourEyes, prima, seconda
    ) -> None:
        p = proposta(quattro, prima)
        quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)
        quattro.spend(prima, p.proposal_id, Power.account_delete, subject_id=BERSAGLIO, now=NOW)

        with pytest.raises(FourEyesError):
            quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)


class TestItGoesStale:
    """Un consenso di ieri non e' un consenso di oggi."""

    def test_a_proposal_nobody_approved_expires(self, quattro: FourEyes, prima, seconda) -> None:
        p = proposta(quattro, prima)

        with pytest.raises(FourEyesError):
            tardi = NOW + PROPOSAL_TTL + timedelta(seconds=1)
            quattro.approve(seconda, p.proposal_id, proof=prova(seconda, tardi), now=tardi)

    def test_an_approval_goes_stale(self, quattro: FourEyes, prima, seconda) -> None:
        """**La finestra in cui una console lasciata aperta cancella un account.**"""
        p = proposta(quattro, prima)
        quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)

        with pytest.raises(FourEyesError):
            quattro.spend(
                prima,
                p.proposal_id,
                Power.account_delete,
                subject_id=BERSAGLIO,
                now=NOW + APPROVAL_TTL + timedelta(seconds=1),
            )

    def test_the_approval_window_is_shorter_than_the_proposal(self) -> None:
        """Da approvata in poi l'azione **si puo' fare**: la finestra si stringe."""
        assert APPROVAL_TTL < PROPOSAL_TTL


class TestEveryStepIsRecorded:
    """S4: anche i tentativi, che sono la parte interessante."""

    def test_the_proposal_is_recorded(self, store: Store, quattro: FourEyes, prima) -> None:
        proposta(quattro, prima)

        righe = store.audit_entries()

        assert len(righe) == 1
        assert righe[0].power is Power.account_delete
        assert righe[0].subject_id == BERSAGLIO
        assert righe[0].reason == MOTIVO

    def test_approving_your_own_proposal_is_recorded_as_refused(
        self, store: Store, quattro: FourEyes, prima, seconda
    ) -> None:
        """**E' cosi' che si presenta un Admin compromesso che non trova il secondo.**"""
        p = proposta(quattro, prima)
        with pytest.raises(FourEyesError):
            quattro.approve(prima, p.proposal_id, proof=prova(prima, NOW), now=NOW)

        assert [entry.allowed for entry in store.audit_entries()] == [True, False]

    def test_a_passer_by_signing_is_recorded_as_refused(
        self, store: Store, quattro: FourEyes, prima, moderatore
    ) -> None:
        p = proposta(quattro, prima)
        with pytest.raises(FourEyesError):
            quattro.approve(moderatore, p.proposal_id, proof=prova(moderatore, NOW), now=NOW)

        righe = store.audit_entries()

        assert righe[-1].allowed is False
        assert righe[-1].operator_id == moderatore.operator_id

    def test_the_whole_ceremony_chains(
        self, store: Store, quattro: FourEyes, prima, seconda
    ) -> None:
        """Le righe della cerimonia stanno nello stesso registro delle altre."""
        p = proposta(quattro, prima)
        quattro.approve(seconda, p.proposal_id, proof=prova(seconda, NOW), now=NOW)
        quattro.spend(prima, p.proposal_id, Power.account_delete, subject_id=BERSAGLIO, now=NOW)

        assert verify_chain(store.audit_entries()) is None


class TestStepUp:
    """D369: prima di un danno si ritocca la chiave.

    Il buco che chiudono: **una console aperta e lasciata incustodita**. Il
    gettone e' valido, e chi passa davanti allo schermo puo' fare tutto quel che
    l'operatore poteva.
    """

    def test_proposing_without_touching_the_key_is_refused(self, quattro: FourEyes, prima) -> None:
        with pytest.raises(StepUpRequired):
            quattro.propose(
                prima,
                Power.account_delete,
                subject_id=BERSAGLIO,
                reason=MOTIVO,
                proof=None,
                now=NOW,
            )

    def test_approving_without_touching_the_key_is_refused(
        self, quattro: FourEyes, prima, seconda
    ) -> None:
        """**Il punto in cui conta di piu'.**

        Senza, i quattro occhi sarebbero due persone **e una console aperta**:
        l'approvazione e' proprio il gesto che qualcuno potrebbe dare passando
        davanti allo schermo di un collega.
        """
        p = proposta(quattro, prima)

        with pytest.raises(FourEyesError):
            quattro.approve(seconda, p.proposal_id, proof=None, now=NOW)

    def test_a_stale_touch_is_not_a_presence(self, quattro: FourEyes, prima) -> None:
        """Una chiave toccata mezz'ora fa non dice dov'e' adesso."""
        vecchia = prova(prima, NOW)

        with pytest.raises(StepUpRequired):
            quattro.propose(
                prima,
                Power.account_delete,
                subject_id=BERSAGLIO,
                reason=MOTIVO,
                proof=vecchia,
                now=NOW + STEP_UP_FRESHNESS + timedelta(seconds=1),
            )

    def test_somebody_elses_key_does_not_count(self, quattro: FourEyes, prima, seconda) -> None:
        """**Due operatori nella stessa stanza.**

        Senza questo controllo il secondo tocca la propria chiave e l'azione del
        primo passa: sarebbe una persona sola travestita da due, cioe' quel che
        i quattro occhi evitano dall'altro lato.
        """
        with pytest.raises(StepUpRequired):
            quattro.propose(
                prima,
                Power.account_delete,
                subject_id=BERSAGLIO,
                reason=MOTIVO,
                proof=prova(seconda),
                now=NOW,
            )

    def test_an_unknown_credential_does_not_count(self, quattro: FourEyes, prima) -> None:
        """Una prova che nomina una chiave che non esiste non prova niente."""
        with pytest.raises(StepUpRequired):
            quattro.propose(
                prima,
                Power.account_delete,
                subject_id=BERSAGLIO,
                reason=MOTIVO,
                proof=SecondFactor(credential_id="ff" * 16, verified_at=NOW),
                now=NOW,
            )

    def test_a_missing_key_is_recorded_as_refused(
        self, store: Store, quattro: FourEyes, prima, seconda
    ) -> None:
        """Anche questo rifiuto entra nel registro (S4)."""
        p = proposta(quattro, prima)
        with pytest.raises(FourEyesError):
            quattro.approve(seconda, p.proposal_id, proof=None, now=NOW)

        assert [entry.allowed for entry in store.audit_entries()] == [True, False]


def proponi(quattro: FourEyes, chi, power: Power, *, action: str | None):
    avviso = power is Power.announcement_publish
    return quattro.propose(
        chi,
        power,
        subject_id="avviso-1" if avviso else BERSAGLIO,
        reason="avviso per tutti" if avviso else MOTIVO,
        proof=prova(chi, NOW),
        now=NOW,
        action=action,
    )


def approva(quattro: FourEyes, chi, p):
    return quattro.approve(chi, p.proposal_id, proof=prova(chi, NOW), now=NOW)


@pytest.fixture
def azione(store: Store) -> str:
    """Il gesto della bozza «avviso-1», che c'e' davvero (C1)."""
    bozza = store.create_announcement(announcement_id="avviso-1", body_md="Ciao", by="op", now=NOW)
    return announcement_action(bozza["content_sha256"])


class TestAnnouncementAlone:
    """Gli avvisi contano solo gli Admin (scelta dell'utente 5.11)."""

    def test_un_admin_con_un_moderator_approva_da_solo(
        self, quattro, prima, moderatore, azione
    ) -> None:
        p = proponi(quattro, prima, Power.announcement_publish, action=azione)
        assert approva(quattro, prima, p).alone

    def test_con_un_secondo_admin_da_solo_no(self, quattro, prima, seconda, azione) -> None:
        p = proponi(quattro, prima, Power.announcement_publish, action=azione)
        with pytest.raises(FourEyesError):
            approva(quattro, prima, p)

    def test_un_admin_revocato_non_conta(self, quattro, store, prima, seconda, azione) -> None:
        store.revoke_operator(operator_id=seconda.operator_id, now=NOW)
        p = proponi(quattro, prima, Power.announcement_publish, action=azione)
        assert approva(quattro, prima, p).alone

    def test_gli_altri_poteri_contano_ancora_il_moderator(self, quattro, prima, moderatore) -> None:
        p = proponi(quattro, prima, Power.account_delete, action=None)
        with pytest.raises(FourEyesError):
            approva(quattro, prima, p)


class TestAnnouncementPublish:
    """D725: l'avviso si approva **per impronta**."""

    def test_senza_impronta_non_si_propone(self, quattro: FourEyes, prima) -> None:
        with pytest.raises(ValueError):
            proponi(quattro, prima, Power.announcement_publish, action=None)

    def test_con_un_gesto_di_ruolo_non_si_propone(self, quattro: FourEyes, prima) -> None:
        with pytest.raises(ValueError):
            proponi(quattro, prima, Power.announcement_publish, action="role:admin")

    def test_un_impronta_senza_bozza_non_si_propone(self, quattro: FourEyes, prima) -> None:
        with pytest.raises(ValueError):
            proponi(
                quattro, prima, Power.announcement_publish, action=announcement_action("a" * 64)
            )

    def test_un_impronta_diversa_non_si_spende(
        self, quattro: FourEyes, prima, seconda, azione
    ) -> None:
        p = proponi(quattro, prima, Power.announcement_publish, action=azione)
        approva(quattro, seconda, p)
        with pytest.raises(FourEyesError):
            quattro.spend(
                prima,
                p.proposal_id,
                Power.announcement_publish,
                subject_id=p.subject_id,
                now=NOW,
                action=announcement_action("b" * 64),
            )

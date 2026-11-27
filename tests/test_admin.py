"""La guardia della console: due ruoli disgiunti, e cosa nessuno fa da solo.

Nessun endpoint qui: `apps/admin` non esiste ancora, ed e' voluto (D363). Quel
che si prova e' che la regola esiste **prima** di cio' che dovra' obbedirle.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from four_monkeys_api import admin_app as admin_app_module
from four_monkeys_api import app as app_module
from four_monkeys_api.admin import (
    ADMIN_SESSION_TTL,
    FOUR_EYES,
    POWERS,
    REASON_REQUIRED,
    UNGRANTED,
    AdminRole,
    NotAuthorised,
    Operator,
    Power,
    ReasonRequired,
    authorise,
)
from four_monkeys_api.auth import SESSION_TTL
from four_monkeys_api.store import Store

NOW = datetime(2026, 8, 31, 9, 0, tzinfo=UTC)


def operator(role: AdminRole) -> Operator:
    return Operator(operator_id=f"op-{role.value}", role=role, created_at=NOW)


ADMIN = operator(AdminRole.admin)
MODERATOR = operator(AdminRole.moderator)


class TestTheTwoRolesAreDisjoint:
    """D56: poteri disgiunti, non una gerarchia."""

    def test_no_power_belongs_to_both_roles(self) -> None:
        """La riga che rende vero «disgiunti».

        Se un potere finisse in tutt'e due, il minimo privilegio smetterebbe di
        essere verificabile e diventerebbe una promessa.
        """
        assert POWERS[AdminRole.admin] & POWERS[AdminRole.moderator] == frozenset()

    def test_every_power_is_granted_or_declared_ungranted(self) -> None:
        """Nessun potere orfano, e nessuno concesso per distrazione.

        Una voce nuova finisce in un ruolo **o** in `UNGRANTED`, mai in nessuno
        dei due: un potere che nessuno ha e' un residuo o un buco che si apre
        appena qualcuno lo assegna in fretta.
        """
        assigned = POWERS[AdminRole.admin] | POWERS[AdminRole.moderator]

        assert assigned | UNGRANTED == frozenset(Power)
        assert assigned & UNGRANTED == frozenset()

    def test_opening_a_session_is_not_a_power_anybody_holds(self) -> None:
        """Si entra **prima** di avere un ruolo da esercitare.

        Se l'accesso fosse concesso da un ruolo, chiederlo alla guardia
        darebbe sempre di no — e qualcuno lo aggiungerebbe a un ruolo per farlo
        passare, dando a quel ruolo una voce che non c'entra.
        """
        assert not ADMIN.can(Power.session_open)
        assert not MODERATOR.can(Power.session_open)

    def test_the_moderator_cannot_do_what_d56_forbids(self) -> None:
        """I «non puo'» di D56, scritti come si leggono."""
        for power in (
            Power.account_delete,
            Power.roles_assign,
            Power.refuge_verify,
            Power.audit_read,
        ):
            assert not MODERATOR.can(power)

    def test_the_admin_does_not_moderate_content(self) -> None:
        """Chi amministra la piattaforma non tocca i contenuti."""
        for power in (
            Power.route_edits_review,
            Power.reports_handle,
            Power.community_suspend,
            Power.catalogue_merge,
        ):
            assert not ADMIN.can(power)


class TestTheGuard:
    """S1: si verifica a ogni richiesta, e si fallisce chiusi."""

    def test_the_right_role_passes(self) -> None:
        authorise(MODERATOR, Power.catalogue_merge)

    def test_the_wrong_role_is_refused(self) -> None:
        with pytest.raises(NotAuthorised):
            authorise(MODERATOR, Power.audit_read)

    def test_nobody_is_refused_like_the_wrong_role(self) -> None:
        """`None` non ha un errore suo.

        Un endpoint che dimentica di risolvere l'operatore deve fallire
        **chiuso**: se «nessun ruolo» avesse un caso a parte, prima o poi
        qualcuno lo tratterebbe come «controllo non pertinente».
        """
        with pytest.raises(NotAuthorised):
            authorise(None, Power.catalogue_merge)

    def test_the_refusal_does_not_say_how_close_you_were(self) -> None:
        """Chi prova non distingue «non sei niente» da «non e' tuo».

        Distinguere direbbe a chi bussa quanto manca.
        """
        with pytest.raises(NotAuthorised) as senza:
            authorise(None, Power.audit_read)
        with pytest.raises(NotAuthorised) as sbagliato:
            authorise(MODERATOR, Power.audit_read)

        assert type(senza.value) is type(sbagliato.value)
        assert str(senza.value) == str(sbagliato.value)


class TestTheReason:
    """S7: le azioni che toccano qualcuno pretendono un motivo scritto."""

    def test_without_a_reason_it_does_not_pass(self) -> None:
        with pytest.raises(ReasonRequired):
            authorise(ADMIN, Power.account_delete)

    def test_a_blank_reason_is_no_reason(self) -> None:
        """Spazi non sono un motivo.

        Il guasto da prendere e' il campo obbligatorio soddisfatto premendo la
        barra: un controllo che accetta il vuoto travestito non e' un controllo.
        """
        with pytest.raises(ReasonRequired):
            authorise(ADMIN, Power.account_delete, reason="   ")

    def test_with_a_reason_it_passes(self) -> None:
        authorise(ADMIN, Power.account_delete, reason="richiesta art. 17")

    def test_a_power_without_a_subject_does_not_ask_for_one(self) -> None:
        """Leggere il registro non tocca nessuno: nessun motivo da scrivere."""
        authorise(ADMIN, Power.audit_read)

    def test_the_role_is_checked_before_the_reason(self) -> None:
        """Un motivo non compra un potere.

        L'ordine conta: se il motivo si controllasse per primo, chi non ha il
        potere scoprirebbe — dall'errore — che gliene manca solo uno.
        """
        with pytest.raises(NotAuthorised):
            authorise(MODERATOR, Power.account_delete, reason="perche' si'")


class TestWhatNobodyDoesAlone:
    """S6: le due azioni da cui non si torna indietro."""

    def test_the_irreversible_powers_need_four_eyes(self) -> None:
        assert FOUR_EYES == frozenset(
            {Power.account_delete, Power.roles_assign, Power.announcement_publish}
        )

    def test_four_eyes_implies_a_reason(self) -> None:
        """Quel che vuole due persone vuole anche il perche'.

        Un secondo Admin che approva senza sapere il motivo non e' un secondo
        paio d'occhi: e' una firma.
        """
        assert FOUR_EYES <= REASON_REQUIRED

    def test_making_another_operator_is_irreversible_too(self) -> None:
        """Assegnare un ruolo **fabbrica chi puo' distruggere**.

        E' la ragione per cui sta accanto alla cancellazione: un Admin
        compromesso che se ne fa un secondo da solo ha vinto due volte.
        """
        assert Power.roles_assign in FOUR_EYES


class TestTheOperatorsAreNotUsers:
    """D363: l'identita' della console non e' l'anagrafica del prodotto."""

    def test_an_operator_is_not_looked_up_among_users(self) -> None:
        """Due tabelle, e nessun ponte.

        Il guasto da impedire e' il privilegio appeso a `users`: verrebbe letto
        — e prima o poi scritto — dagli stessi endpoint che servono l'app.
        """
        store = Store()
        store.create_operator(
            operator_id="op-1", email="mod@example.org", role=AdminRole.moderator, now=NOW
        )

        assert store.user_by_email("mod@example.org") is None
        assert store.operator_by_email("mod@example.org") is not None

    def test_a_user_has_no_role_to_read(self) -> None:
        """Un'identita' dell'app non porta nessun ruolo.

        Non c'e' un `role` da guardare su `users`: e' la ragione per cui una
        richiesta dell'app non puo' sbagliare a leggerlo.
        """
        store = Store()
        with store._read() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}

        assert "role" not in columns

    def test_the_role_comes_back_as_it_went_in(self) -> None:
        store = Store()
        store.create_operator(
            operator_id="op-2", email="admin@example.org", role=AdminRole.admin, now=NOW
        )

        found = store.operator_by_id("op-2")

        assert found is not None
        assert found.role is AdminRole.admin
        assert found.can(Power.audit_read)


class TestTheConsoleSession:
    """S7: sessioni brevi, e la scadenza controllata dove si legge."""

    def test_a_console_session_is_much_shorter_than_the_app(self) -> None:
        """Trenta minuti contro trenta giorni.

        La sessione di un utente vale i suoi dati; questa vale la piattaforma
        (R17).
        """
        assert ADMIN_SESSION_TTL < SESSION_TTL
        assert ADMIN_SESSION_TTL <= timedelta(minutes=30)

    def test_a_live_session_finds_its_operator(self) -> None:
        store = Store()
        store.create_operator(
            operator_id="op-3", email="admin@example.org", role=AdminRole.admin, now=NOW
        )
        store.create_operator_session(
            token_hash="impronta",
            operator_id="op-3",
            now=NOW,
            expires_at=NOW + ADMIN_SESSION_TTL,
        )

        found = store.operator_session("impronta", NOW + timedelta(minutes=5))

        assert found is not None
        assert found.operator_id == "op-3"

    def test_an_expired_session_answers_nobody(self) -> None:
        """Scaduta vuol dire scaduta, anche se la riga c'e' ancora.

        Una sessione che risponde comunque e' una sessione che non scade.
        """
        store = Store()
        store.create_operator(
            operator_id="op-4", email="admin@example.org", role=AdminRole.admin, now=NOW
        )
        store.create_operator_session(
            token_hash="impronta",
            operator_id="op-4",
            now=NOW,
            expires_at=NOW + ADMIN_SESSION_TTL,
        )

        assert store.operator_session("impronta", NOW + timedelta(hours=1)) is None

    def test_an_app_token_does_not_open_the_console(self) -> None:
        """I due gettoni vivono in tabelle diverse.

        Il guasto da impedire e' la query scritta male che scambia l'uno per
        l'altro: qui non c'e' nessuna riga da trovare.
        """
        store = Store()
        user = store.create_user(
            user_id="user-1", email="ragno@example.org", user_tag="ragno", now=NOW
        )
        store.create_session(
            token_hash="gettone-app",
            user_id=user.user_id,
            now=NOW,
            expires_at=NOW + timedelta(days=30),
        )

        assert store.operator_session("gettone-app", NOW) is None

    def test_a_revoked_session_stops_answering(self) -> None:
        store = Store()
        store.create_operator(
            operator_id="op-5", email="admin@example.org", role=AdminRole.admin, now=NOW
        )
        store.create_operator_session(
            token_hash="impronta",
            operator_id="op-5",
            now=NOW,
            expires_at=NOW + ADMIN_SESSION_TTL,
        )
        store.revoke_operator_session("impronta")

        assert store.operator_session("impronta", NOW) is None


class TestThePowersWithoutAnEndpoint:
    """D405, D411: due poteri esistono e nessuna rotta li esercita.

    **Non e' un buco, ed e' il punto della classe.** `UNGRANTED` copre il
    potere che *nessun ruolo* ha; questi invece sono concessi e la guardia li
    riconosce — manca lo stato da governare, che e' un'altra cosa e si chiude
    in un altro modo. Senza questa riga la differenza non e' scritta da
    nessuna parte, e il primo che passa la legge come lavoro dimenticato.
    """

    #: I due, e **perche'** non hanno una rotta (D407, D411).
    #:
    #: `platform_configure` **e' uscito da qui il 15.10** (D614): il tetto
    #: globale dei magic link e' il primo parametro che il codice legge davvero.
    #:
    #: I due **presuppongono un catalogo che si scrive, e quello
    #: adottato si scarica** (D411). Il catalogo vie esiste — `Routes` sul
    #: device, la schermata che le inserisce — ma viaggia come **pacchetto
    #: firmato** (`PackageKind.routes`, D272), quindi non c'e' un posto dove
    #: proporre una modifica ne' due righe che diventino un doppione: chi
    #: corregge una via lo fa dove il pacchetto si compila, fuori dall'app.
    #:
    #: `reports_handle` **e' uscito da qui il 02.09** (D407): la rimozione
    #: temporanea di foto e bio gli ha dato le sue tre rotte.
    SENZA_ROTTA = frozenset(
        {
            Power.route_edits_review,
            Power.catalogue_merge,
        }
    )

    def _poteri_citati_dalle_rotte(self) -> frozenset[Power]:
        """Quali poteri `admin_app.py` nomina davvero.

        Si legge il **sorgente** e non l'applicazione perche' una rotta non
        dichiara il suo potere in modo interrogabile a runtime: lo passa a
        `_guard()`. Leggere il testo e' grezzo ma vero — e quel che conta e'
        accorgersi del giorno in cui un nome nuovo compare.
        """
        sorgente = (
            Path(admin_app_module.__file__).read_text(encoding="utf-8")  # type: ignore[arg-type]
        )
        return frozenset(potere for potere in Power if f"Power.{potere.value}" in sorgente)

    def test_these_two_have_no_route(self) -> None:
        """Il giorno che uno ne prende una, **questo test si accorge**.

        E deve: aggiungere l'endpoint senza scrivere la decisione che dice
        cosa governa e' il modo in cui un potere si riempie di stato inventato
        per avere qualcosa da fare.
        """
        citati = self._poteri_citati_dalle_rotte()

        assert self.SENZA_ROTTA & citati == frozenset(), (
            "un potere che D405 dichiara senza rotta ora ne ha una: "
            "si aggiorni D405, o si tolga la rotta"
        )

    def test_every_other_power_has_one(self) -> None:
        """L'altro verso, o l'elenco invecchierebbe in silenzio.

        Senza questo, cancellare una rotta lascerebbe `SENZA_ROTTA`
        incompleta e nessuno se ne accorgerebbe: l'elenco direbbe «due» per
        sempre.
        """
        citati = self._poteri_citati_dalle_rotte()
        # Le voci di `UNGRANTED` si annotano soltanto (D637): nessuna rotta le esercita.
        esercitabili = frozenset(Power) - self.SENZA_ROTTA - UNGRANTED

        assert esercitabili <= citati, (
            f"poteri senza rotta e non dichiarati in D405: {esercitabili - citati}"
        )

    def test_they_are_granted_all_the_same(self) -> None:
        """**Concessi ma non esercitabili**, che e' diverso da `UNGRANTED`.

        Se finissero li' per «pulizia», il giorno che la rotta arriva
        nessun ruolo l'avrebbe e qualcuno assegnerebbe il potere di corsa —
        probabilmente al ruolo sbagliato.
        """
        concessi = POWERS[AdminRole.admin] | POWERS[AdminRole.moderator]

        assert self.SENZA_ROTTA <= concessi
        assert self.SENZA_ROTTA & UNGRANTED == frozenset()

    def test_both_are_moderator_powers(self) -> None:
        """Sono del Moderator, e **vogliono la stessa cosa**.

        Fissa che quel che resta della coda di moderazione dipende da **come il
        catalogo viaggia** (D411), non da una funzione mancante: chi li aprira'
        trova qui che sono due e di chi sono, senza rileggere D56.
        """
        assert self.SENZA_ROTTA & POWERS[AdminRole.admin] == frozenset()
        assert self.SENZA_ROTTA & POWERS[AdminRole.moderator] == {
            Power.route_edits_review,
            Power.catalogue_merge,
        }

    def test_the_catalogue_is_read_only_and_that_is_why(self) -> None:
        """D411: **il vincolo che tiene in piedi le due assenze.**

        `route_edits_review` e `catalogue_merge` non hanno una rotta perche' il
        catalogo **si scarica** (`PackageKind.routes`, D272) invece di
        scriversi: non c'e' un posto dove proporre una modifica, ne' due righe
        sul server che diventino un doppione.

        Il giorno che il server accettasse una via scritta da un device questo
        test diventa rosso — ed e' il momento in cui **D411 va riletta**, non
        una formalita': cambierebbe la ragione per cui quei due poteri
        aspettano.
        """
        from four_monkeys_api import catalogs

        assert "routes" in catalogs.KINDS, (
            "gli itinerari non sono piu' un pacchetto: si rilegga D411"
        )

        sorgente = Path(app_module.__file__).read_text(encoding="utf-8")  # type: ignore[arg-type]
        for scrittura in ('.post("/routes', '.put("/routes', '.patch("/routes'):
            assert scrittura not in sorgente, (
                f"il server accetta {scrittura}: il catalogo non e' piu' di sola "
                "lettura, e D411 va riletta"
            )

    def test_handling_reports_now_has_one(self) -> None:
        """D407, e **il verso che conta**: e' il primo potere uscito da qui.

        Se un giorno le rotte delle rimozioni sparissero, questo test resta
        rosso finche' qualcuno non aggiorna D407 — che e' il momento in cui
        R14 va riletto, non una formalita'.
        """
        assert Power.reports_handle in self._poteri_citati_dalle_rotte()

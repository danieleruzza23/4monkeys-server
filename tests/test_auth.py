"""Come si entra, e soprattutto come non si entra (D69)."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from four_monkeys_api import parameters
from four_monkeys_api.auth import (
    LOGIN_CODE_ATTEMPTS,
    LOGIN_CODE_FAILURES_SEED,
    MAGIC_LINK_MAX,
    MAGIC_LINK_TTL,
    SESSION_TTL,
    Auth,
    AuthError,
    GoogleIdentity,
    TooManyRequests,
    normalise_email,
    token_hash,
)
from four_monkeys_api.refuges import seed
from four_monkeys_api.store import Store

NOW = datetime(2026, 7, 31, 8, 0, tzinfo=UTC)
CLIENT_ID = "123456.apps.googleusercontent.com"
EMAIL = "riccardo@example.com"


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


@pytest.fixture
def auth(store: Store) -> Auth:
    return Auth(store, google_client_id=CLIENT_ID)


def google(**overrides: object) -> GoogleIdentity:
    fields: dict[str, object] = {
        "email": EMAIL,
        "email_verified": True,
        "audience": CLIENT_ID,
        "issuer": "https://accounts.google.com",
        "expires_at": NOW + timedelta(minutes=30),
    }
    fields.update(overrides)
    return GoogleIdentity(**fields)  # type: ignore[arg-type]


class TestSessions:
    def test_a_session_opens_and_answers(self, auth: Auth) -> None:
        user = auth.user_for_email(EMAIL, NOW)
        token = auth.open_session(user, NOW)

        assert auth.user_for(token, NOW).user_id == user.user_id

    def test_the_server_keeps_the_print_not_the_token(self, auth: Auth, store: Store) -> None:
        user = auth.user_for_email(EMAIL, NOW)
        token = auth.open_session(user, NOW)

        # Un dump del database non deve far entrare nessuno come qualcun altro.
        stored = store._db.execute("SELECT token_hash FROM sessions").fetchone()
        assert stored["token_hash"] == token_hash(token)
        assert token not in stored["token_hash"]

    def test_an_expired_session_is_refused(self, auth: Auth) -> None:
        user = auth.user_for_email(EMAIL, NOW)
        token = auth.open_session(user, NOW)

        with pytest.raises(AuthError):
            auth.user_for(token, NOW + SESSION_TTL + timedelta(seconds=1))

    def test_a_revoked_session_stops_answering(self, auth: Auth) -> None:
        user = auth.user_for_email(EMAIL, NOW)
        token = auth.open_session(user, NOW)
        auth.close_session(token)

        with pytest.raises(AuthError):
            auth.user_for(token, NOW)

    def test_an_invented_token_is_refused(self, auth: Auth) -> None:
        with pytest.raises(AuthError):
            auth.user_for("questo-me-lo-sono-inventato", NOW)


def other(code: str) -> str:
    """Un codice sbagliato, ma a sei cifre."""
    return f"{(int(code) + 1) % 10**6:06d}"


class TestMagicLink:
    """Il codice a 6 cifre per email (D686)."""

    def test_it_opens_a_session_once(self, auth: Auth) -> None:
        code = auth.request_magic_link(EMAIL, NOW)
        user = auth.redeem_magic_link(EMAIL, code, NOW)

        assert user.email == EMAIL

        # Un codice che vale ancora dopo essere stato usato e' una password
        # mandata in chiaro per email.
        with pytest.raises(AuthError):
            auth.redeem_magic_link(EMAIL, code, NOW)

    def test_the_code_is_six_digits(self, auth: Auth) -> None:
        code = auth.request_magic_link(EMAIL, NOW)

        assert len(code) == 6
        assert code.isdigit()

    def test_the_code_alone_does_not_open(self, auth: Auth) -> None:
        """Con migliaia di codici vivi, uno a caso aprirebbe qualcuno."""
        code = auth.request_magic_link(EMAIL, NOW)

        with pytest.raises(AuthError):
            auth.redeem_magic_link("altro@example.com", code, NOW)

    def test_the_email_is_normalised_and_spaces_are_dropped(self, auth: Auth) -> None:
        code = auth.request_magic_link(EMAIL, NOW)

        user = auth.redeem_magic_link(f"  {EMAIL.upper()} ", f"{code[:3]} {code[3:]}", NOW)

        assert user.email == EMAIL

    def test_an_expired_code_is_refused(self, auth: Auth) -> None:
        code = auth.request_magic_link(EMAIL, NOW)

        with pytest.raises(AuthError):
            auth.redeem_magic_link(EMAIL, code, NOW + MAGIC_LINK_TTL + timedelta(seconds=1))

    def test_five_wrong_codes_burn_it(self, auth: Auth) -> None:
        code = auth.request_magic_link(EMAIL, NOW)
        for _ in range(LOGIN_CODE_ATTEMPTS):
            with pytest.raises(AuthError):
                auth.redeem_magic_link(EMAIL, other(code), NOW)

        # Quello giusto, arrivato dopo: troppo tardi, l'email e' chiusa (D702).
        with pytest.raises(TooManyRequests):
            auth.redeem_magic_link(EMAIL, code, NOW)

    def test_four_wrong_codes_do_not(self, auth: Auth) -> None:
        code = auth.request_magic_link(EMAIL, NOW)
        for _ in range(LOGIN_CODE_ATTEMPTS - 1):
            with pytest.raises(AuthError):
                auth.redeem_magic_link(EMAIL, other(code), NOW)

        assert auth.redeem_magic_link(EMAIL, code, NOW).email == EMAIL

    def test_a_new_code_does_not_reset_the_count(self, auth: Auth) -> None:
        """Il conto e' per email: chiederne un altro non ridà cinque tentativi.

        Dopo i cinque l'email e' chiusa (D702): il codice nuovo non si chiede
        nemmeno. Il conto ereditato si vede con quattro errori e un codice nuovo.
        """
        first = auth.request_magic_link(EMAIL, NOW)
        for _ in range(LOGIN_CODE_ATTEMPTS - 1):
            with pytest.raises(AuthError):
                auth.redeem_magic_link(EMAIL, other(first), NOW)

        second = auth.request_magic_link(EMAIL, NOW)
        with pytest.raises(AuthError):
            auth.redeem_magic_link(EMAIL, other(second), NOW)

        with pytest.raises(TooManyRequests):
            auth.redeem_magic_link(EMAIL, second, NOW)

    def test_a_burnt_code_still_counts_for_the_ceiling(self, auth: Auth, store: Store) -> None:
        """Cancellarlo azzererebbe il tetto per email, e con lui il conto.

        I codici si bruciano a mano: con cinque errori l'email si chiuderebbe
        (D702), e il 429 non direbbe piu' quale dei due tetti l'ha dato.
        """
        for _ in range(MAGIC_LINK_MAX):
            auth.request_magic_link(EMAIL, NOW)
        store._db.execute("UPDATE magic_links SET attempts = ?", (LOGIN_CODE_ATTEMPTS,))

        with pytest.raises(TooManyRequests):
            auth.request_magic_link(EMAIL, NOW)
        assert store.login_locked(EMAIL, NOW) is False

    def test_a_dump_does_not_give_the_code_back(self, auth: Auth, store: Store) -> None:
        """L'impronta e' un HMAC con chiave: 10^6 SHA-256 si provano in un istante."""
        code = auth.request_magic_link(EMAIL, NOW)

        stored = store._db.execute("SELECT code_hash FROM magic_links").fetchone()["code_hash"]
        assert stored != hashlib.sha256(code.encode()).hexdigest()
        assert stored != hashlib.sha256(f"{EMAIL}:{code}".encode()).hexdigest()
        assert code not in stored

    def test_two_codes_for_the_same_address_both_work(self, auth: Auth) -> None:
        """Chi ne ha chiesto un secondo puo' ancora usare il primo arrivato."""
        first = auth.request_magic_link(EMAIL, NOW)
        auth.request_magic_link(EMAIL, NOW)

        assert auth.redeem_magic_link(EMAIL, first, NOW).email == EMAIL

    def test_an_old_token_table_is_rebuilt(self, tmp_path: Path) -> None:
        """Il server in produzione ha la tabella del gettone (D686)."""
        path = tmp_path / "vecchio.sqlite3"
        old = sqlite3.connect(path)
        old.execute(
            "CREATE TABLE magic_links (token_hash TEXT PRIMARY KEY, email TEXT NOT NULL,"
            " created_at TEXT NOT NULL, expires_at TEXT NOT NULL)"
        )
        old.execute("INSERT INTO magic_links VALUES ('h', 'a@b.c', 'x', 'y')")
        old.commit()
        old.close()

        reopened = Store(str(path))
        try:
            fresh = Auth(reopened)
            code = fresh.request_magic_link(EMAIL, NOW)
            assert fresh.redeem_magic_link(EMAIL, code, NOW).email == EMAIL
        finally:
            reopened.close()

    def test_there_is_a_ceiling_per_email(self, auth: Auth) -> None:
        for _ in range(MAGIC_LINK_MAX):
            auth.request_magic_link(EMAIL, NOW)

        # Senza tetto il server e' il modo piu' comodo per riempire la casella
        # di posta di qualcun altro.
        with pytest.raises(TooManyRequests):
            auth.request_magic_link(EMAIL, NOW)

    def test_the_ceiling_lets_go(self, auth: Auth) -> None:
        for _ in range(MAGIC_LINK_MAX):
            auth.request_magic_link(EMAIL, NOW)

        auth.request_magic_link(EMAIL, NOW + timedelta(hours=1))

    def test_the_ceiling_is_per_email(self, auth: Auth) -> None:
        for _ in range(MAGIC_LINK_MAX):
            auth.request_magic_link(EMAIL, NOW)

        auth.request_magic_link("altro@example.com", NOW)


def console(store: Store, key: str, value: int) -> None:
    store.set_platform_parameter(key, value=value, reason="prova", by="op", now=NOW)


class TestCodeFormats:
    """Il formato si sceglie dalla console (D687)."""

    @pytest.mark.parametrize(
        ("format", "alphabet", "length"),
        [
            (2, parameters.DIGITS, 6),
            (3, parameters.DIGITS, 8),
            (4, parameters.ALNUM, 6),
            (5, parameters.ALNUM, 8),
        ],
    )
    def test_each_format_opens(
        self, auth: Auth, store: Store, format: int, alphabet: str, length: int
    ) -> None:
        console(store, parameters.LOGIN_CODE_FORMAT, format)

        code = auth.request_magic_link(EMAIL, NOW)

        assert len(code) == length
        assert set(code) <= set(alphabet)
        assert auth.redeem_magic_link(EMAIL, code, NOW).email == EMAIL

    def test_the_old_token_still_works(self, auth: Auth, store: Store) -> None:
        console(store, parameters.LOGIN_CODE_FORMAT, 1)

        code = auth.request_magic_link(EMAIL, NOW)

        assert len(code) == 43
        assert auth.redeem_magic_link(EMAIL, f" {code}\n", NOW).email == EMAIL

    def test_the_token_is_case_sensitive(self, auth: Auth, store: Store) -> None:
        console(store, parameters.LOGIN_CODE_FORMAT, 1)
        code = auth.request_magic_link(EMAIL, NOW)
        flipped = code.swapcase()
        if flipped == code:
            pytest.skip("gettone senza lettere")

        with pytest.raises(AuthError):
            auth.redeem_magic_link(EMAIL, flipped, NOW)

    def test_alnum_reads_lowercase_and_lookalikes(self, auth: Auth, store: Store) -> None:
        """Chi legge da una mail scrive o per 0 e l per 1: l'alfabeto non le ha."""
        console(store, parameters.LOGIN_CODE_FORMAT, 5)
        code = auth.request_magic_link(EMAIL, NOW)
        typed = code.lower().replace("0", "o").replace("1", "l")

        assert auth.redeem_magic_link(EMAIL, f"{typed[:4]}-{typed[4:]}", NOW).email == EMAIL

    def test_a_code_sent_before_the_change_still_opens(self, auth: Auth, store: Store) -> None:
        """Il formato e' della riga: cambiarlo non brucia i codici in viaggio."""
        code = auth.request_magic_link(EMAIL, NOW)
        console(store, parameters.LOGIN_CODE_FORMAT, 1)

        assert auth.redeem_magic_link(EMAIL, code, NOW).email == EMAIL

    def test_the_alphabet_has_no_lookalikes(self) -> None:
        assert not set("ILOU") & set(parameters.ALNUM)
        assert len(parameters.ALNUM) == 32


class TestGlobalFailureBudget:
    """Troppi codici sbagliati di tutti: si ferma l'email, non Google (D687)."""

    def test_past_the_budget_nobody_gets_in_by_email(self, auth: Auth, store: Store) -> None:
        console(store, parameters.LOGIN_CODE_FAILURES_MAX, 10)
        mine = auth.request_magic_link(EMAIL, NOW)
        # Dieci indirizzi diversi, un errore ciascuno: il tetto per email non
        # scatta su nessuno.
        for i in range(10):
            address = f"x{i}@example.com"
            code = auth.request_magic_link(address, NOW)
            with pytest.raises(AuthError):
                auth.redeem_magic_link(address, other(code), NOW)

        with pytest.raises(TooManyRequests):
            auth.redeem_magic_link(EMAIL, mine, NOW)

    def test_the_budget_lets_go_with_the_window(self, auth: Auth, store: Store) -> None:
        console(store, parameters.LOGIN_CODE_FAILURES_MAX, 10)
        for i in range(10):
            address = f"x{i}@example.com"
            code = auth.request_magic_link(address, NOW)
            with pytest.raises(AuthError):
                auth.redeem_magic_link(address, other(code), NOW)

        later = NOW + MAGIC_LINK_TTL + timedelta(minutes=1)
        mine = auth.request_magic_link(EMAIL, later)
        assert auth.redeem_magic_link(EMAIL, mine, later).email == EMAIL

    def test_a_throttled_attempt_does_not_count(self, auth: Auth, store: Store) -> None:
        """Un rifiuto per il tetto non e' un errore: non brucia il codice."""
        console(store, parameters.LOGIN_CODE_FAILURES_MAX, 10)
        mine = auth.request_magic_link(EMAIL, NOW)
        for i in range(10):
            address = f"x{i}@example.com"
            code = auth.request_magic_link(address, NOW)
            with pytest.raises(AuthError):
                auth.redeem_magic_link(address, other(code), NOW)
        for _ in range(LOGIN_CODE_ATTEMPTS):
            with pytest.raises(TooManyRequests):
                auth.redeem_magic_link(EMAIL, other(mine), NOW)

        console(store, parameters.LOGIN_CODE_FAILURES_MAX, 1000)
        assert auth.redeem_magic_link(EMAIL, mine, NOW).email == EMAIL

    def test_the_seed_is_two_thousand(self) -> None:
        assert LOGIN_CODE_FAILURES_SEED == 2000

    def test_the_failures_table_says_nothing_about_who(self, store: Store) -> None:
        columns = {
            row["name"] for row in store._db.execute("PRAGMA table_info(login_code_failures)")
        }
        assert columns == {"at"}


class TestGoogle:
    def test_a_good_token_opens_the_identity(self, auth: Auth) -> None:
        user = auth.accept_google(google(), NOW)

        assert user.email == EMAIL

    def test_a_token_for_another_application_is_refused(self, auth: Auth) -> None:
        # Un ID token emesso per un'altra app e' comunque valido: accettarlo
        # vorrebbe dire far entrare chiunque possieda un'app Google.
        with pytest.raises(AuthError):
            auth.accept_google(google(audience="altra-app.apps.googleusercontent.com"), NOW)

    def test_another_issuer_is_refused(self, auth: Auth) -> None:
        with pytest.raises(AuthError):
            auth.accept_google(google(issuer="https://accounts.example.com"), NOW)

    def test_an_expired_token_is_refused(self, auth: Auth) -> None:
        with pytest.raises(AuthError):
            auth.accept_google(google(expires_at=NOW - timedelta(seconds=1)), NOW)

    def test_an_unverified_email_is_refused(self, auth: Auth) -> None:
        # Un'email non verificata non prova niente su chi la possiede.
        with pytest.raises(AuthError):
            auth.accept_google(google(email_verified=False), NOW)

    def test_without_configuration_nobody_enters(self, store: Store) -> None:
        # Meglio non far entrare nessuno che accettare qualunque `aud` perche'
        # non c'e' niente con cui confrontarlo.
        with pytest.raises(AuthError):
            Auth(store).accept_google(google(), NOW)


class TestIdentity:
    def test_the_same_email_is_the_same_person(self, auth: Auth) -> None:
        first = auth.user_for_email(EMAIL, NOW)
        second = auth.user_for_email(EMAIL.upper(), NOW)

        assert first.user_id == second.user_id

    def test_google_and_the_magic_link_land_on_the_same_person(self, auth: Auth) -> None:
        # Chi entra un giorno con Google e il giorno dopo con l'email deve
        # ritrovare la propria cordata, non un secondo account vuoto.
        by_link = auth.redeem_magic_link(EMAIL, auth.request_magic_link(EMAIL, NOW), NOW)
        by_google = auth.accept_google(google(), NOW)

        assert by_link.user_id == by_google.user_id

    def test_the_tag_does_not_give_away_the_address(self, auth: Auth) -> None:
        user = auth.user_for_email("mario.rossi@example.com", NOW)

        assert "@" not in user.user_tag
        assert "example" not in user.user_tag

    def test_two_alike_addresses_do_not_collide(self, auth: Auth) -> None:
        first = auth.user_for_email("mario.rossi@example.com", NOW)
        second = auth.user_for_email("mario.rossi@altro.it", NOW)

        assert first.user_tag != second.user_tag

    def test_normalising_takes_spaces_and_case(self) -> None:
        assert normalise_email("  Mario@Example.COM ") == "mario@example.com"


class TestARefugeHasAPersonalTag:
    """Il tag del rifugio vive nel registro, non sulla persona (spec ruoli).

    Riscrive D442/D532d: l'accesso non assegna piu' il tag del registro e non
    sposta chi lo occupa; il rifugio si trova dal registro (`refuge_user`).
    """

    def test_a_refuge_gets_a_personal_tag_at_the_first_access(
        self, auth: Auth, store: Store
    ) -> None:
        seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"})

        entered = auth.user_for_email("gestione@brioschi.it", NOW)

        assert entered.user_tag == "gestione"

    def test_somebody_else_still_gets_a_tag_from_their_mailbox(
        self, auth: Auth, store: Store
    ) -> None:
        seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"})

        entered = auth.user_for_email("riccardo@example.com", NOW)

        assert entered.user_tag == "riccardo"

    def test_a_refuge_registered_later_keeps_its_personal_tag(
        self, auth: Auth, store: Store
    ) -> None:
        first = auth.user_for_email("gestione@brioschi.it", NOW)
        assert first.user_tag == "gestione"

        seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"})
        again = auth.user_for_email("gestione@brioschi.it", NOW)

        assert again.user_id == first.user_id
        assert again.user_tag == "gestione"

    def test_a_registered_tag_is_not_handed_out_as_a_fallback(
        self, auth: Auth, store: Store
    ) -> None:
        """Una casella `rifbrioschi@` non riceve il tag di un rifugio."""
        seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"})

        impostor = auth.user_for_email("rifbrioschi@example.com", NOW)

        assert impostor.user_tag != "rifbrioschi"

    def test_the_refuge_access_does_not_move_who_holds_the_tag(
        self, auth: Auth, store: Store
    ) -> None:
        """Il rifugio non riprende il tag del registro come persona: lo trova
        dal registro, chi lo occupa resta com'e'."""
        impostor = auth.user_for_email("chiunque@example.com", NOW)
        store.rename_user(user_id=impostor.user_id, user_tag="rifbrioschi")
        seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"})

        entered = auth.user_for_email("gestione@brioschi.it", NOW)

        assert entered.user_tag != "rifbrioschi"
        held = store.user_by_id(impostor.user_id)
        assert held is not None
        assert held.user_tag == "rifbrioschi"

    def test_an_existing_refuge_keeps_its_tag(self, auth: Auth, store: Store) -> None:
        """Anche per chi c'era gia' (cambio di gestione, D196, o occupazione)."""
        refuge = auth.user_for_email("gestione@brioschi.it", NOW)
        impostor = auth.user_for_email("chiunque@example.com", NOW)
        store.rename_user(user_id=impostor.user_id, user_tag="rifbrioschi")
        seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"})

        entered = auth.user_for_email("gestione@brioschi.it", NOW)

        assert entered.user_id == refuge.user_id
        assert entered.user_tag == refuge.user_tag

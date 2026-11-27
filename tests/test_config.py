"""La configurazione: che il file `.env` venga letto davvero.

Non e' un dettaglio da niente. Finche' nessuno lo leggeva, il server partiva
con `google_client_id = None` e `dev_mode = False` — cioe' l'accesso con Google
rispondeva 401 qualunque ID ci fosse scritto, e il magic link non veniva
recapitato ne' per email ne' nel log. Due sintomi molto diversi, una causa
sola, e nessun test che la vedesse.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from four_monkeys_api.config import ENV_FILE, PREFIX, read_env_file, settings_from_env


def write_env(directory: Path, body: str) -> Path:
    path = directory / ENV_FILE
    path.write_text(body, encoding="utf-8")
    return path


class TestReadEnvFile:
    def test_it_reads_name_and_value(self, tmp_path: Path) -> None:
        write_env(tmp_path, "FOUR_MONKEYS_DB_PATH=qui.sqlite3\n")

        assert read_env_file(tmp_path / ENV_FILE) == {"FOUR_MONKEYS_DB_PATH": "qui.sqlite3"}

    def test_comments_and_blank_lines_are_ignored(self, tmp_path: Path) -> None:
        write_env(
            tmp_path,
            "# un commento\n\n  \nFOUR_MONKEYS_DEV_MODE=true\n# un altro\n",
        )

        assert read_env_file(tmp_path / ENV_FILE) == {"FOUR_MONKEYS_DEV_MODE": "true"}

    def test_quotes_around_the_value_come_off(self, tmp_path: Path) -> None:
        # Chi le mette si aspetta che delimitino, non che facciano parte
        # dell'ID client.
        write_env(tmp_path, 'FOUR_MONKEYS_GOOGLE_CLIENT_ID="123.apps.googleusercontent.com"\n')

        assert read_env_file(tmp_path / ENV_FILE) == {
            "FOUR_MONKEYS_GOOGLE_CLIENT_ID": "123.apps.googleusercontent.com"
        }

    def test_a_value_may_contain_an_equals(self, tmp_path: Path) -> None:
        write_env(tmp_path, "FOUR_MONKEYS_DB_PATH=a=b\n")

        assert read_env_file(tmp_path / ENV_FILE) == {"FOUR_MONKEYS_DB_PATH": "a=b"}

    def test_a_missing_file_is_not_an_error(self, tmp_path: Path) -> None:
        # Un server senza `.env` parte lo stesso, sui valori di default.
        assert read_env_file(tmp_path / ENV_FILE) == {}


class TestSettingsFromEnv:
    def test_the_file_is_read_when_nothing_is_exported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        write_env(
            tmp_path,
            "FOUR_MONKEYS_GOOGLE_CLIENT_ID=web.apps.googleusercontent.com\n"
            "FOUR_MONKEYS_DEV_MODE=true\n",
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("FOUR_MONKEYS_GOOGLE_CLIENT_ID", raising=False)
        monkeypatch.delenv("FOUR_MONKEYS_DEV_MODE", raising=False)

        settings = settings_from_env()

        assert settings.google_client_id == "web.apps.googleusercontent.com"
        assert settings.dev_mode is True

    def test_the_environment_wins_over_the_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        write_env(tmp_path, "FOUR_MONKEYS_GOOGLE_CLIENT_ID=dal-file\n")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("FOUR_MONKEYS_GOOGLE_CLIENT_ID", "esportato")

        # Chi esporta a mano lo fa per sovrascrivere, di solito per provare una
        # cosa al volo: trovarselo ignorato costerebbe mezz'ora.
        assert settings_from_env().google_client_id == "esportato"

    def test_an_explicit_mapping_ignores_the_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        write_env(tmp_path, "FOUR_MONKEYS_GOOGLE_CLIENT_ID=dal-file\n")
        monkeypatch.chdir(tmp_path)

        # I test devono poter descrivere una configurazione senza che il `.env`
        # di chi li esegue ci finisca dentro.
        settings = settings_from_env({"FOUR_MONKEYS_DB_PATH": ":memory:"})

        assert settings.google_client_id is None
        assert settings.database_path == ":memory:"


class TestForcingTheRoles:
    """I ruoli imposti a mano, per provare (D211)."""

    def test_it_is_off_unless_asked(self) -> None:
        assert settings_from_env({"FOUR_MONKEYS_DEV_MODE": "true"}).force_roles is None

    def test_in_development_it_takes(self) -> None:
        settings = settings_from_env(
            {"FOUR_MONKEYS_DEV_MODE": "true", "FOUR_MONKEYS_FORCE_ROLES": "refuge"}
        )
        assert settings.force_roles == ("refuge",)

    def test_it_is_ignored_outside_development(self) -> None:
        """**La riga che conta.**

        Senza questa condizione dichiararsi rifugio sarebbe una variabile
        d'ambiente, e il registro dei `@rifTag` (D196) smetterebbe di essere
        l'unica prova — cioe' esattamente la cosa che D210 tiene sul server.
        """
        settings = settings_from_env({"FOUR_MONKEYS_FORCE_ROLES": "refuge"})
        assert settings.force_roles is None

    def test_the_case_and_the_spaces_do_not_matter(self) -> None:
        settings = settings_from_env(
            {"FOUR_MONKEYS_DEV_MODE": "true", "FOUR_MONKEYS_FORCE_ROLES": "  Refuge "}
        )
        assert settings.force_roles == ("refuge",)

    @pytest.mark.parametrize("written", ["albergo", "rifugio", "true", "1", "user,admin"])
    def test_what_is_not_a_role_is_ignored(self, written: str) -> None:
        """Si ignora invece di sollevare: un server che non parte per una
        variabile di comodo sarebbe peggio del problema che risolve. Ma lo
        dice nel log, perche' una variabile accesa che non fa niente e' mezz'ora
        persa a capire perche'."""
        settings = settings_from_env(
            {"FOUR_MONKEYS_DEV_MODE": "true", "FOUR_MONKEYS_FORCE_ROLES": written}
        )
        assert settings.force_roles is None


class TestThePhotoShowcaseNeedsSomeoneWhoRemoves:
    """Il presidio dell'interruttore (R14).

    R14 dice che il debito non e' aperto — la vetrina e' spenta e la foto non
    esce — e che **il rischio residuo e' l'interruttore acceso per
    distrazione**, non il codice mancante. Questi test sono quel presidio:
    accendere le facce pubbliche senza un canale di rimozione dichiarato non e'
    una configurazione valida, e il server non parte.
    """

    def test_the_showcase_is_off_and_needs_no_contact(self) -> None:
        """Il default vero: spento, e senza recapito non c'e' niente da
        presidiare."""
        settings = settings_from_env({})

        assert settings.community_photos_public is False
        assert settings.moderation_contact == ""

    def test_turning_it_on_without_a_contact_refuses_to_start(self) -> None:
        """**La riga che conta.** Non «la foto non esce»: il server **non
        parte**. Vietare la foto e lasciar partire il server sarebbe la stessa
        scelta al contrario, e il giorno in cui qualcuno accende la vetrina
        nessuno se ne accorgerebbe."""
        with pytest.raises(ValueError) as refusal:
            settings_from_env({"FOUR_MONKEYS_COMMUNITY_PHOTOS_PUBLIC": "true"})

        # Il messaggio nomina **la variabile che manca**: chi lo legge sta
        # cercando cosa scrivere, non conferma di aver sbagliato.
        assert "MODERATION_CONTACT" in str(refusal.value)

    def test_a_contact_made_of_spaces_is_no_contact(self) -> None:
        """Uno spazio soddisfa «non vuoto» e non risponde a nessuna
        segnalazione."""
        with pytest.raises(ValueError):
            settings_from_env(
                {
                    "FOUR_MONKEYS_COMMUNITY_PHOTOS_PUBLIC": "true",
                    "FOUR_MONKEYS_MODERATION_CONTACT": "   ",
                }
            )

    def test_with_a_contact_it_starts(self) -> None:
        settings = settings_from_env(
            {
                "FOUR_MONKEYS_COMMUNITY_PHOTOS_PUBLIC": "true",
                "FOUR_MONKEYS_MODERATION_CONTACT": "moderazione@example.org",
            }
        )

        assert settings.community_photos_public is True
        assert settings.moderation_contact == "moderazione@example.org"

    def test_a_contact_alone_is_harmless(self) -> None:
        """Dichiarare il recapito a vetrina spenta e' lecito: e' il verso in cui
        ci si prepara."""
        settings = settings_from_env({"FOUR_MONKEYS_MODERATION_CONTACT": "moderazione@example.org"})

        assert settings.community_photos_public is False


class TestTheConsoleOrigin:
    """D366: senza origine attesa, una passkey non protegge da niente."""

    def test_declaring_only_the_rp_id_stops_the_server(self) -> None:
        """**I due vanno insieme o nessuno dei due.**

        Il server non parte, invece di partire meta' sicuro: senza origine
        accetterebbe una firma da qualunque pagina.
        """
        with pytest.raises(ValueError):
            settings_from_env({f"{PREFIX}ADMIN_RP_ID": "console.example"})

    def test_declaring_only_the_origin_stops_the_server(self) -> None:
        with pytest.raises(ValueError):
            settings_from_env({f"{PREFIX}ADMIN_ORIGIN": "https://console.example"})

    def test_neither_is_a_console_that_is_off(self) -> None:
        """Assente vuol dire spenta, non aperta.

        E' il verso giusto dei due: l'altro renderebbe il giorno del deploy
        indistinguibile da quello dello sviluppo.
        """
        settings = settings_from_env({})

        assert settings.admin_rp_id == ""
        assert settings.admin_origin == ""

    def test_a_trailing_slash_is_refused(self) -> None:
        """Non e' un dettaglio estetico.

        L'origine che il browser firma non porta la barra: il confronto
        fallirebbe **sempre**, dando una console che rifiuta tutti senza dire
        perche'.
        """
        with pytest.raises(ValueError):
            settings_from_env(
                {
                    f"{PREFIX}ADMIN_RP_ID": "console.example",
                    f"{PREFIX}ADMIN_ORIGIN": "https://console.example/",
                }
            )

    def test_both_together_are_accepted(self) -> None:
        settings = settings_from_env(
            {
                f"{PREFIX}ADMIN_RP_ID": "console.example",
                f"{PREFIX}ADMIN_ORIGIN": "https://console.example",
            }
        )

        assert settings.admin_rp_id == "console.example"


KEY = "k" * 40


class TestTheSmtpSender:
    """D482: il mittente del magic link fuori da `dev_mode`."""

    def test_declaring_only_the_host_stops_the_server(self) -> None:
        with pytest.raises(ValueError):
            settings_from_env({f"{PREFIX}SMTP_HOST": "smtp.example.org"})

    def test_declaring_only_the_from_address_stops_the_server(self) -> None:
        with pytest.raises(ValueError):
            settings_from_env({f"{PREFIX}SMTP_FROM": "noreply@example.org"})

    def test_neither_is_no_sender_configured(self) -> None:
        settings = settings_from_env({})

        assert settings.smtp_host == ""
        assert settings.smtp_from == ""

    def test_both_together_are_accepted(self) -> None:
        settings = settings_from_env(
            {
                f"{PREFIX}SMTP_HOST": "smtp.example.org",
                f"{PREFIX}SMTP_PORT": "465",
                f"{PREFIX}SMTP_USER": "invii@example.org",
                f"{PREFIX}SMTP_PASSWORD": "segreto",
                f"{PREFIX}SMTP_FROM": "noreply@example.org",
                f"{PREFIX}LOGIN_CODE_KEY": KEY,
            }
        )

        assert settings.smtp_host == "smtp.example.org"
        assert settings.smtp_port == 465
        assert settings.smtp_user == "invii@example.org"
        assert settings.smtp_password == "segreto"
        assert settings.smtp_from == "noreply@example.org"

    def test_the_port_defaults_to_the_usual_submission_port(self) -> None:
        settings = settings_from_env(
            {
                f"{PREFIX}SMTP_HOST": "smtp.example.org",
                f"{PREFIX}SMTP_FROM": "noreply@example.org",
                f"{PREFIX}LOGIN_CODE_KEY": KEY,
            }
        )

        assert settings.smtp_port == 587

    def test_a_sender_without_the_code_key_stops_the_server(self) -> None:
        """Codici per email senza chiave: l'impronta si rovescia da un dump (D686)."""
        with pytest.raises(ValueError, match="LOGIN_CODE_KEY"):
            settings_from_env(
                {
                    f"{PREFIX}SMTP_HOST": "smtp.example.org",
                    f"{PREFIX}SMTP_FROM": "noreply@example.org",
                }
            )

    def test_a_short_code_key_stops_the_server(self) -> None:
        with pytest.raises(ValueError, match="32"):
            settings_from_env({f"{PREFIX}LOGIN_CODE_KEY": "corta"})

    def test_the_code_key_is_not_in_the_repr(self) -> None:
        assert KEY not in repr(settings_from_env({f"{PREFIX}LOGIN_CODE_KEY": KEY}))

"""Il recapito del magic link fuori da `dev_mode` (D482)."""

from __future__ import annotations

import smtplib
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from four_monkeys_api.app import _deliver
from four_monkeys_api.config import Settings

NOW = datetime(2026, 9, 14, 8, 0, tzinfo=UTC)
EMAIL = "riccardo@example.com"
TOKEN = "un-gettone"


def settings(**smtp: str | int) -> Settings:
    return Settings(database_path=":memory:", google_client_id=None, dev_mode=False, **smtp)


class TestWithoutSmtpConfigured:
    def test_it_fails_loudly_instead_of_pretending_to_send(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """**Fallire rumorosamente e' meglio che riuscire di nascosto.**

        Nessun SMTP configurato, `dev_mode` spento: nessun tentativo di rete,
        solo un log che dice che non e' partito.
        """
        with caplog.at_level("ERROR"):
            _deliver(settings(), EMAIL, TOKEN, MagicMock())

        assert "non recapitato" in caplog.text
        assert "nessun SMTP configurato" in caplog.text
        # Senza l'indirizzo (D638): il log di processo non dice chi entra.
        assert EMAIL not in caplog.text


class TestWithSmtpConfigured:
    def _settings(self) -> Settings:
        return settings(
            smtp_host="smtp.example.org",
            smtp_port=587,
            smtp_user="invii@example.org",
            smtp_password="segreto",
            smtp_from="noreply@example.org",
        )

    def test_it_sends_through_smtp(self, monkeypatch: pytest.MonkeyPatch) -> None:
        smtp = MagicMock()
        smtp.__enter__.return_value = smtp
        constructor = MagicMock(return_value=smtp)
        monkeypatch.setattr(smtplib, "SMTP", constructor)

        _deliver(self._settings(), EMAIL, TOKEN, MagicMock())

        constructor.assert_called_once_with("smtp.example.org", 587, timeout=10)
        smtp.starttls.assert_called_once()
        smtp.login.assert_called_once_with("invii@example.org", "segreto")
        smtp.send_message.assert_called_once()

        message = smtp.send_message.call_args[0][0]
        assert message["To"] == EMAIL
        assert message["From"] == "noreply@example.org"
        assert TOKEN in message.get_content()

    def test_port_465_uses_implicit_tls_without_starttls(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """465 e' TLS fin dalla connessione: chiamare `starttls()` sopra
        fallirebbe l'handshake contro un server vero."""
        plain = MagicMock(side_effect=AssertionError("SMTP in chiaro non va usato su 465"))
        ssl_smtp = MagicMock()
        ssl_smtp.__enter__.return_value = ssl_smtp
        monkeypatch.setattr(smtplib, "SMTP", plain)
        monkeypatch.setattr(smtplib, "SMTP_SSL", MagicMock(return_value=ssl_smtp))

        via_465 = settings(
            smtp_host="smtp.example.org", smtp_port=465, smtp_from="noreply@example.org"
        )
        _deliver(via_465, EMAIL, TOKEN, MagicMock())

        plain.assert_not_called()
        ssl_smtp.starttls.assert_not_called()
        ssl_smtp.send_message.assert_called_once()

    def test_without_a_user_it_does_not_try_to_log_in(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Alcuni server SMTP non chiedono autenticazione: `smtp_user` vuoto
        non deve produrre un login con credenziali vuote."""
        smtp = MagicMock()
        smtp.__enter__.return_value = smtp
        monkeypatch.setattr(smtplib, "SMTP", MagicMock(return_value=smtp))

        no_auth = settings(smtp_host="smtp.example.org", smtp_from="noreply@example.org")
        _deliver(no_auth, EMAIL, TOKEN, MagicMock())

        smtp.login.assert_not_called()

    def test_a_failed_send_is_logged_not_raised(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Un fallimento di rete e' uno stato esplicito nel log, non un'eccezione
        che risale fino al chiamante: la risposta resta identica che l'invio
        riesca o no, per non dire a chi chiama se l'indirizzo esiste davvero."""
        smtp = MagicMock()
        smtp.__enter__.return_value = smtp
        smtp.send_message.side_effect = OSError("connessione rifiutata")
        monkeypatch.setattr(smtplib, "SMTP", MagicMock(return_value=smtp))

        with caplog.at_level("ERROR"):
            _deliver(self._settings(), EMAIL, TOKEN, MagicMock())

        assert "invio SMTP fallito" in caplog.text
        assert EMAIL not in caplog.text

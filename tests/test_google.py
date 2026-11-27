"""La traduzione dei claim di Google. Senza rete: una suite che dipende dai
server di Google non e' una suite, e' un termometro della loro disponibilita'."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from four_monkeys_api.auth import AuthError
from four_monkeys_api.google import identity_from_claims

EXPIRY = datetime(2026, 7, 31, 9, 0, tzinfo=UTC)


def claims(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "email": "riccardo@example.com",
        "email_verified": "true",
        "aud": "123456.apps.googleusercontent.com",
        "iss": "https://accounts.google.com",
        "exp": str(int(EXPIRY.timestamp())),
    }
    base.update(overrides)
    return base


def test_it_reads_what_google_sends() -> None:
    identity = identity_from_claims(claims())

    assert identity.email == "riccardo@example.com"
    assert identity.email_verified
    assert identity.expires_at == EXPIRY


def test_email_verified_arrives_as_a_string() -> None:
    # Google manda "true"/"false", non un booleano JSON. Preso per booleano,
    # la stringa "false" sarebbe vera, e passerebbe chiunque.
    assert not identity_from_claims(claims(email_verified="false")).email_verified


@pytest.mark.parametrize("value", ["", "1", "yes", "True "])
def test_anything_else_counts_as_unverified(value: str) -> None:
    # In dubbio non si entra.
    assert not identity_from_claims(claims(email_verified=value)).email_verified


@pytest.mark.parametrize("missing", ["email", "aud", "iss", "exp"])
def test_a_missing_field_is_an_error_not_a_default(missing: str) -> None:
    incomplete = claims()
    del incomplete[missing]

    with pytest.raises(AuthError):
        identity_from_claims(incomplete)


def test_a_nonsense_expiry_is_an_error() -> None:
    with pytest.raises(AuthError):
        identity_from_claims(claims(exp="domani"))

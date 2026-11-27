"""Un authenticator software, per provare la verifica invece di fidarsene.

Senza questo i test delle passkey verificherebbero solo che il codice chiama la
libreria — non che i controlli **mordano**. Qui si producono risposte firmate
davvero, e si possono produrre anche **sbagliate a comando**: firma buona ma
origine di un altro dominio, utente non verificato, contatore che non cresce.
Sono i tre modi realistici di entrare in una console, e vanno visti fallire.

Non e' codice di produzione e non deve diventarlo: e' il lato client di
WebAuthn, che in produzione sta nel browser.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url

#: I bit di `flags` in `authenticatorData`, come li definisce la specifica.
_USER_PRESENT = 0x01
_USER_VERIFIED = 0x04
#: `BE` — la credenziale **puo'** essere copiata (multi_device).
_BACKUP_ELIGIBLE = 0x08
#: `BS` — al momento della firma risultava copiata altrove.
_BACKUP_STATE = 0x10
_ATTESTED_DATA = 0x40


@dataclass
class FakeAuthenticator:
    """Una chiave software: una coppia ECDSA P-256 e un contatore."""

    rp_id: str
    origin: str
    credential_id: bytes = b"\x01" * 32
    sign_count: int = 0
    _key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )

    # --- pezzi comuni -----------------------------------------------------

    def _rp_id_hash(self, rp_id: str | None = None) -> bytes:
        return hashlib.sha256((rp_id or self.rp_id).encode()).digest()

    def _client_data(self, kind: str, challenge: bytes, origin: str | None = None) -> bytes:
        """Il `clientDataJSON` che il browser comporrebbe.

        **L'origine sta qui dentro ed e' firmata**: e' esattamente il pezzo che
        rende una passkey resistente al phishing, e il motivo per cui un test
        puo' fingere un dominio diverso solo cambiando questa stringa.
        """
        return json.dumps(
            {
                "type": kind,
                "challenge": bytes_to_base64url(challenge),
                "origin": origin or self.origin,
                "crossOrigin": False,
            },
            separators=(",", ":"),
        ).encode()

    def _cose_key(self) -> bytes:
        """La chiave pubblica in COSE, come la mette l'authenticator."""
        numbers = self._key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,  # kty: EC2
                3: -7,  # alg: ES256
                -1: 1,  # crv: P-256
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )

    def _auth_data(self, *, flags: int, rp_id: str | None = None, attested: bool = False) -> bytes:
        data = self._rp_id_hash(rp_id) + struct.pack(">BI", flags, self.sign_count)
        if attested:
            key = self._cose_key()
            data += (
                b"\x00" * 16  # aaguid: nessuno, l'attestation e' `none`
                + struct.pack(">H", len(self.credential_id))
                + self.credential_id
                + key
            )
        return data

    # --- risposte ---------------------------------------------------------

    def register(
        self,
        challenge: bytes,
        *,
        user_verified: bool = True,
        synced: bool = False,
        backed_up: bool = False,
    ) -> str:
        """La risposta a una `navigator.credentials.create()`.

        `synced` finge una passkey di iCloud o Google: **copiabile per
        progetto**, quindi senza contatore utile (D367).
        """
        flags = _USER_PRESENT | _ATTESTED_DATA
        if user_verified:
            flags |= _USER_VERIFIED
        if synced:
            flags |= _BACKUP_ELIGIBLE
        if backed_up:
            flags |= _BACKUP_ELIGIBLE | _BACKUP_STATE

        auth_data = self._auth_data(flags=flags, attested=True)
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        client_data = self._client_data("webauthn.create", challenge)

        return json.dumps(
            {
                "id": bytes_to_base64url(self.credential_id),
                "rawId": bytes_to_base64url(self.credential_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": bytes_to_base64url(client_data),
                    "attestationObject": bytes_to_base64url(attestation),
                },
                "clientExtensionResults": {},
            }
        )

    def authenticate(
        self,
        challenge: bytes,
        *,
        user_verified: bool = True,
        origin: str | None = None,
        rp_id: str | None = None,
        bump: int = 1,
        credential_id: bytes | None = None,
        synced: bool = False,
        backed_up: bool = False,
    ) -> str:
        """La risposta a una `navigator.credentials.get()`.

        I parametri servono a **fabbricare i guasti**: un'origine altrui, un
        utente non verificato, un contatore che non cresce. Ciascuno e' un modo
        realistico di provare a entrare, e ciascuno ha il suo test.
        """
        self.sign_count += bump
        flags = _USER_PRESENT | (_USER_VERIFIED if user_verified else 0)
        if synced:
            flags |= _BACKUP_ELIGIBLE
        if backed_up:
            flags |= _BACKUP_ELIGIBLE | _BACKUP_STATE

        auth_data = self._auth_data(flags=flags, rp_id=rp_id)
        client_data = self._client_data("webauthn.get", challenge, origin=origin)
        signature = self._key.sign(
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )

        shown = credential_id or self.credential_id
        return json.dumps(
            {
                "id": bytes_to_base64url(shown),
                "rawId": bytes_to_base64url(shown),
                "type": "public-key",
                "response": {
                    "clientDataJSON": bytes_to_base64url(client_data),
                    "authenticatorData": bytes_to_base64url(auth_data),
                    "signature": bytes_to_base64url(signature),
                    "userHandle": None,
                },
                "clientExtensionResults": {},
            }
        )

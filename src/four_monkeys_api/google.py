"""Verifica dell'ID token di Google, senza librerie di crittografia.

Si chiede a Google. `tokeninfo` e' l'endpoint ufficiale di verifica: gli si
passa l'ID token e risponde con i claim gia' validati, oppure con un errore.

**Cosa si accetta scegliendo questa strada**, che e' giusto sia scritto e non
scoperto dopo: un giro di rete a ogni accesso, e se Google e' irraggiungibile in
quel momento non si entra. La firma si potrebbe verificare in locale con le
chiavi pubbliche in cache — nessun giro di rete, nessuna dipendenza dal loro
uptime — ma vuole una libreria di crittografia. Con il server in locale (D68) e
un accesso ogni tanto, il giro di rete non si nota; il giorno del deploy
pubblico la scelta va rifatta.

`urllib` di libreria standard e non `httpx`: `httpx` resta una dipendenza di
**sviluppo**, per il TestClient. Una chiamata sola non giustifica di portarsela
in produzione.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Protocol

from .auth import AuthError, GoogleIdentity

TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"

#: Oltre questo si rinuncia. Meglio un accesso che fallisce presto e si puo'
#: ritentare che una richiesta appesa a tempo indefinito.
TIMEOUT_SECONDS = 5


class GoogleVerifier(Protocol):
    """Chi sa dire cosa Google afferma su un ID token.

    Un protocollo e non una funzione concreta perche' i test devono poter
    verificare le regole d'accesso **senza toccare la rete**: una suite che
    dipende dai server di Google non e' una suite, e' un termometro della loro
    disponibilita'.
    """

    def verify(self, id_token: str) -> GoogleIdentity: ...


class TokenInfoVerifier:
    """Verifica chiedendo a Google."""

    def __init__(self, *, url: str = TOKENINFO_URL, timeout: int = TIMEOUT_SECONDS) -> None:
        self._url = url
        self._timeout = timeout

    def verify(self, id_token: str) -> GoogleIdentity:
        query = urllib.parse.urlencode({"id_token": id_token})
        try:
            # L'URL e' fisso e in https: l'unica parte che arriva da fuori e' il
            # gettone, che passa dalla codifica dei parametri.
            with urllib.request.urlopen(f"{self._url}?{query}", timeout=self._timeout) as response:
                claims = json.load(response)
        except urllib.error.HTTPError as error:
            # 400 da tokeninfo vuol dire "token non valido". Non si distingue
            # dal resto verso il chiamante: sapere *perche'* aiuta chi prova.
            raise AuthError("token non accettato da Google") from error
        except (urllib.error.URLError, TimeoutError, ValueError) as error:
            raise AuthError("verifica con Google non riuscita") from error

        return identity_from_claims(claims)


def identity_from_claims(claims: dict[str, object]) -> GoogleIdentity:
    """Traduce i claim, senza deciderne la validita'.

    Chi decide e' `Auth.accept_google`: `aud`, `iss`, `exp` e l'email verificata
    sono regole di accesso, e stanno dove stanno tutte le altre. Qui si sbaglia
    solo se un campo obbligatorio manca.
    """
    try:
        expires_at = datetime.fromtimestamp(int(str(claims["exp"])), tz=UTC)
        return GoogleIdentity(
            email=str(claims["email"]),
            # Google lo manda come stringa "true"/"false", non come booleano.
            # Qualunque cosa diversa da "true" vale non verificata: in dubbio
            # non si entra.
            email_verified=str(claims.get("email_verified", "")).lower() == "true",
            audience=str(claims["aud"]),
            issuer=str(claims["iss"]),
            expires_at=expires_at,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise AuthError("risposta di Google incompleta") from error

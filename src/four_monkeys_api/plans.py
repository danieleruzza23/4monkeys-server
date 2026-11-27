"""Il piano dell'account, Base o Pro, verificato qui (D745b, S1).

**Il server decide**: il telefono legge il verdetto (`GET /me/plan`) e lo tiene
per l'offline, ma un rifiuto per piano lo da' solo il server. Con
`pro_plan_enforced` spento (D869) tutti valgono Pro e niente si rifiuta.

**La ricevuta dello store la verifica un `ReceiptValidator`.** Quello vero
parla con Apple e Google e vuole le loro credenziali, **solo qui** (S8) e
l'app pubblicata: ⚠️ non esiste ancora. Il seme risponde «store non
disponibile»; i test ne iniettano uno finto.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Protocol

#: «Mi interessa» al giorno col Base (D745d). Il tetto D41 vale in piu'.
BASE_INTERESTS_PER_DAY = 5

#: Il prodotto annuale (D868a), stesso id dell'app (`proAnnualProductId`).
PRO_ANNUAL_PRODUCT_ID = "pro_annual"


#: Chi ha scritto un Pro dato dalla console (D884), nella colonna `store`.
CONSOLE_SOURCE = "console"

#: Il Pro «permanente» della console (D884): una scadenza che non arriva.
#: **Non `None`**: un Pro senza scadenza vale Base (D745e) sul server e su
#: ogni telefono gia' installato.
PERMANENT_UNTIL = datetime(9999, 12, 31, tzinfo=UTC)


class Plan(str, Enum):
    BASE = "base"
    TRIAL = "trial"
    PRO = "pro"


class Store(str, Enum):
    APPLE = "apple"
    GOOGLE = "google"


@dataclass(frozen=True)
class AccountPlan:
    """L'ultimo verdetto su un account. `expires_at` `None` col Base."""

    plan: Plan
    expires_at: datetime | None
    verified_at: datetime | None

    def effective(self, now: datetime) -> Plan:
        """Prova e Pro scaduti, o senza scadenza, valgono Base (D745e)."""
        if self.plan is Plan.BASE or self.expires_at is None or now >= self.expires_at:
            return Plan.BASE
        return self.plan


BASE = AccountPlan(plan=Plan.BASE, expires_at=None, verified_at=None)


@dataclass(frozen=True)
class VerifiedReceipt:
    """Quel che lo store dice di una ricevuta valida."""

    plan: Plan
    expires_at: datetime
    #: L'acquisto, stabile fra i rinnovi (Apple `originalTransactionId`,
    #: Google `purchaseToken` del primo acquisto): **lega la ricevuta a un
    #: account** (D898). Il server ne tiene solo l'impronta.
    transaction_id: str


class ReceiptRejected(Exception):
    """La ricevuta non vale: scaduta, di un altro prodotto, falsa."""


class StoreUnavailable(Exception):
    """Lo store non si puo' interrogare da qui (credenziali, rete)."""


class ReceiptValidator(Protocol):
    def verify(self, *, store: Store, product_id: str, receipt: str) -> VerifiedReceipt: ...


class UnavailableReceiptValidator:
    """Il seme: **nessuno store collegato**, e lo dice (⚠️ D745b)."""

    def verify(self, *, store: Store, product_id: str, receipt: str) -> VerifiedReceipt:
        raise StoreUnavailable


def is_base(plan: AccountPlan, *, enforced: bool, now: datetime) -> bool:
    """Se i limiti del Base valgono per questo account adesso (D869b)."""
    return enforced and plan.effective(now) is Plan.BASE

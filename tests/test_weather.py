"""Il meteo di una parete, e cosa succede quando non risponde (D281).

**Nessun giro di rete in prova**: l'`opener` si inietta, come `GoogleVerifier`
e' un protocollo. Un test che uscisse davvero fallirebbe in galleria e
passerebbe per il motivo sbagliato in ufficio.

Quel che questi test tengono fermo:

- **"non lo so" non e' "sereno"**: un guasto risale come tale, e non come una
  previsione di zeri che farebbe partire chi doveva restare a casa;
- **ogni cifra puo' mancare** senza portarsi via le altre;
- **sette giorni e non trenta** (D279), perche' oltre non e' una previsione.
"""

from __future__ import annotations

import json
import urllib.error
from datetime import date
from io import BytesIO
from typing import Self

import pytest

from four_monkeys_api.weather import (
    DAILY_FIELDS,
    FORECAST_DAYS,
    HOURLY_FIELDS,
    WeatherUnavailable,
    forecast,
)

FIRST = date(2026, 8, 19)

#: «non passato», per distinguere «lascia il valore di prova» da «mandalo vuoto».
_KEEP = object()


class FakeAnswer:
    """Quel che `urlopen` restituisce: un contesto che si legge una volta."""

    def __init__(self, payload: object) -> None:
        self._body = BytesIO(json.dumps(payload).encode("utf-8"))

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body.read()


def opener_for(payload: object, seen: list[str] | None = None):
    def opener(url: str, timeout: float | None = None):
        if seen is not None:
            seen.append(url)
        return FakeAnswer(payload)

    return opener


def daily(days: int = 3, hourly: object = _KEEP, **overrides: object) -> dict:
    stamps = [f"2026-08-{19 + i}" for i in range(days)]
    body = {
        "time": stamps,
        "weather_code": [0] * days,
        "temperature_2m_max": [18.0] * days,
        "temperature_2m_min": [10.0] * days,
        "precipitation_sum": [0.0] * days,
        "wind_speed_10m_max": [9.0] * days,
        "wind_direction_10m_dominant": [90] * days,
    }
    body.update(overrides)

    # Lo zero termico arriva **a ore**, come dal servizio vero: ventiquattro
    # letture per giorno, e la piu' alta e' quella del giorno.
    if hourly is _KEEP:
        hourly = {
            "time": [f"{d}T{h:02d}:00" for d in stamps for h in range(24)],
            "freezing_level_height": [3000.0] * (days * 24),
        }

    out: dict = {"daily": body}
    if hourly is not None:
        out["hourly"] = hourly
    return out


class TestQuelCheTorna:
    def test_una_riga_per_giorno(self) -> None:
        days = forecast(
            latitude=45.94,
            longitude=9.38,
            first=FIRST,
            opener=opener_for(daily(3)),
        )

        assert [d.day for d in days] == [
            date(2026, 8, 19),
            date(2026, 8, 20),
            date(2026, 8, 21),
        ]

    def test_le_cinque_cifre_arrivano(self) -> None:
        """Massima, minima, precipitazioni, vento, zero termico."""
        first = forecast(
            latitude=45.94,
            longitude=9.38,
            first=FIRST,
            opener=opener_for(daily(1)),
        )[0]

        assert first.temp_max == 18.0
        assert first.temp_min == 10.0
        assert first.precipitation_mm == 0.0
        assert first.wind_kmh == 9.0
        assert first.wind_direction == 90
        assert first.freezing_level_m == 3000.0

    def test_una_cifra_assente_non_porta_via_le_altre(self) -> None:
        """**Assente non e' zero.**

        Una stazione che non da' lo zero termico non lo mette a livello del
        mare: resta `None`, e chi legge mostra un trattino.
        """
        first = forecast(
            latitude=45.94,
            longitude=9.38,
            first=FIRST,
            opener=opener_for(daily(1, hourly=None)),
        )[0]

        assert first.freezing_level_m is None
        assert first.temp_max == 18.0

    def test_mai_piu_di_sette_giorni(self) -> None:
        """**D279 sta anche qui**, non solo nella schermata."""
        seen: list[str] = []
        forecast(
            latitude=45.94,
            longitude=9.38,
            first=FIRST,
            days=30,
            opener=opener_for(daily(7), seen),
        )

        # Sette giorni contati da oggi: il settimo e' il 25.
        assert "end_date=2026-08-25" in seen[0]
        assert FORECAST_DAYS == 7


class TestQuandoNonRisponde:
    """**"Non lo so" non e' "sereno".**"""

    def test_la_rete_giu_risale_come_guasto(self) -> None:
        def broken(url: str, timeout: float | None = None):
            raise urllib.error.URLError("niente rete")

        with pytest.raises(WeatherUnavailable):
            forecast(latitude=45.94, longitude=9.38, first=FIRST, opener=broken)

    def test_una_risposta_senza_giorni_e_un_guasto(self) -> None:
        """Non una previsione vuota: la differenza e' fra "non c'e' niente da
        dire" e "non si e' potuto chiedere"."""
        with pytest.raises(WeatherUnavailable):
            forecast(
                latitude=45.94,
                longitude=9.38,
                first=FIRST,
                opener=opener_for({"daily": {}}),
            )

    def test_json_storto_e_un_guasto(self) -> None:
        class Rubbish:
            def __enter__(self):
                return self

            def __exit__(self, *_: object) -> None:
                return None

            def read(self) -> bytes:
                return b"non e' json"

        with pytest.raises(WeatherUnavailable):
            forecast(
                latitude=45.94,
                longitude=9.38,
                first=FIRST,
                opener=lambda url, timeout=None: Rubbish(),
            )


class TestIlNomeDelleVariabili:
    """**I nomi che si chiedono devono esistere davvero** (D283).

    Il guasto: `freezing_level_height_max` fra le variabili giornaliere non
    esiste, e Open-Meteo rifiuta **l'intera richiesta** con 400 — niente meteo
    affatto, non una cifra in meno. I test lo lasciavano passare perche'
    l'`opener` finto **accetta qualunque nome**: risponde con quel che gli si
    dice, e non ha idea di cosa il servizio vero conosca.

    Questi test guardano **la richiesta che parte**, non la risposta che si
    finge: e' l'unico modo di prendere un nome sbagliato senza uscire in rete.
    """

    def test_lo_zero_termico_si_chiede_fra_le_orarie(self) -> None:
        """**Non fra le giornaliere**: li' non esiste, e la richiesta muore."""
        seen: list[str] = []
        forecast(
            latitude=45.94,
            longitude=9.38,
            first=FIRST,
            opener=opener_for(daily(7), seen),
        )

        daily_part = seen[0].split("daily=")[1].split("&")[0]
        assert "freezing_level_height" not in daily_part
        assert "hourly=freezing_level_height" in seen[0]

    def test_si_chiedono_solo_variabili_note(self) -> None:
        """Elenco chiuso: un nome nuovo va verificato col servizio, non
        scritto e sperato."""
        assert set(DAILY_FIELDS) <= {
            "weather_code",
            "temperature_2m_max",
            "temperature_2m_min",
            "precipitation_sum",
            "wind_speed_10m_max",
            "wind_direction_10m_dominant",
        }
        assert set(HOURLY_FIELDS) == {"freezing_level_height"}


class TestLoZeroTermico:
    def test_il_giorno_prende_la_quota_piu_alta(self) -> None:
        """**Il massimo e non la media**: la domanda di chi parte e' «fin dove
        trovo ghiaccio», cioe' il caso peggiore della giornata."""
        hours = {
            "time": [f"2026-08-19T{h:02d}:00" for h in range(24)],
            "freezing_level_height": [3000.0] * 12 + [4200.0] + [3100.0] * 11,
        }
        first = forecast(
            latitude=45.94,
            longitude=9.38,
            first=FIRST,
            opener=opener_for(daily(1, hourly=hours)),
        )[0]

        assert first.freezing_level_m == 4200.0

    def test_un_ora_storta_non_porta_via_il_giorno(self) -> None:
        hours = {
            "time": [f"2026-08-19T{h:02d}:00" for h in range(24)],
            "freezing_level_height": [None] * 23 + [3500.0],
        }
        first = forecast(
            latitude=45.94,
            longitude=9.38,
            first=FIRST,
            opener=opener_for(daily(1, hourly=hours)),
        )[0]

        assert first.freezing_level_m == 3500.0

"""Il meteo di una parete, giorno per giorno (D281).

**Il server fa da tramite, e non e' un dettaglio di comodo.** L'app non parla
con nessuno fuori da `ApiClient` (CLAUDE.md), e qui la ragione e' anche di
riservatezza: se ogni telefono interrogasse il servizio meteo per conto suo,
quel servizio vedrebbe le coordinate delle pareti che ciascuno sta guardando —
cioe' un registro di dove sta per andare la gente, che e' esattamente quel che
`crowding_plans` evita non avendo la colonna dell'autore. Passando di qui, il
terzo vede il nostro server e una coordinata, senza sapere per chi.

`urllib` di libreria standard e non `httpx`, per la ragione di `google.py`:
`httpx` resta una dipendenza di sviluppo, e una chiamata non giustifica di
portarsela in produzione.

**Open-Meteo**: niente chiave, niente registrazione, licenza aperta per uso non
commerciale. Da' esattamente le cinque cifre che la schermata mostra — massima,
minima, precipitazioni, vento, zero termico — su previsione giornaliera.

⚠️ **Sette giorni e non di piu'** (D279): oltre, la previsione non e' una
previsione. Il limite sta qui e non solo nella schermata, o il giorno che
qualcuno chiamasse questo modulo da un'altra parte lo troverebbe assente.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import date, datetime, timedelta

OPEN_METEO_URL = "https://api.open-meteo.com/v1/forecast"

#: Le sette colonne giornaliere che la schermata mostra, nell'ordine in cui le
#: legge. Una costante e non un letterale dentro la query: sono anche i nomi
#: delle chiavi che si rileggono dalla risposta, e tenerli in due posti
#: significherebbe rinominarne uno e non l'altro.
DAILY_FIELDS = (
    "weather_code",
    "temperature_2m_max",
    "temperature_2m_min",
    "precipitation_sum",
    "wind_speed_10m_max",
    "wind_direction_10m_dominant",
)

#: Lo zero termico si chiede **a ore**, e non e' una svista: Open-Meteo non ha
#: una variabile giornaliera per la quota di gelo — `freezing_level_height`
#: esiste solo oraria. Chiederla fra le giornaliere fa fallire **l'intera
#: richiesta** con 400, cioe' niente meteo affatto e non una cifra in meno: e'
#: il guasto che questa riga esiste per non rifare.
HOURLY_FIELDS = ("freezing_level_height",)

#: Oltre questo si rinuncia: il meteo e' un di piu' della schermata, e non deve
#: tenerla appesa. Chi legge mostra la sua assenza, non un errore.
TIMEOUT_SECONDS = 6

#: Quanti giorni si guardano avanti, oggi compreso (D279).
#:
#: **Sette, e la ragione non e' il servizio meteo**: una pianificazione oltre i
#: sei giorni non e' attendibile, quindi il calendario non li mostra e questo
#: non li chiede. Alzarlo qui senza alzarlo la' darebbe giorni che nessuno
#: guarda.
FORECAST_DAYS = 7


@dataclass(frozen=True, slots=True)
class DayWeather:
    """Il meteo di un giorno su una parete (D281).

    **Ogni cifra puo' mancare**, e mancare non e' zero: una stazione che non
    da' lo zero termico non lo mette a livello del mare. Chi legge mostra un
    trattino, che e' un'altra cosa da "0 m".
    """

    day: date

    #: Il codice WMO di quel che fa: da' l'icona (sole, nuvola, pioggia, neve).
    #: **Un codice e non una parola**: la parola sarebbe in una lingua sola, e
    #: le lingue del prodotto stanno negli `.arb` (V1).
    code: int | None
    temp_max: float | None
    temp_min: float | None

    #: Millimetri attesi nel giorno.
    precipitation_mm: float | None

    #: Vento massimo, km/h, e da dove viene in gradi (0 = Nord).
    wind_kmh: float | None
    wind_direction: int | None

    #: La quota dello zero termico, in metri.
    freezing_level_m: float | None


class WeatherUnavailable(Exception):
    """Il meteo non si e' potuto chiedere.

    **Un'eccezione e non una previsione vuota**: "non lo so" e "sereno" non
    sono la stessa cosa, e restituire zeri farebbe partire chi doveva restare a
    casa. Chi chiama la traduce in un'assenza dichiarata.
    """


def _number(row: list, index: int) -> float | None:
    """Il numero in posizione, o `None` se non c'e' o non e' un numero."""
    if index >= len(row):
        return None
    value = row[index]
    return float(value) if isinstance(value, (int, float)) else None


def _freezing_by_day(hourly: object) -> dict[date, float]:
    """La quota di gelo **piu' alta del giorno**, dalle ventiquattro ore.

    Open-Meteo la da' solo oraria, quindi la giornata si ricava qui.

    **Il massimo e non la media**: la quota sale col sole e la domanda di chi
    parte e' «fin dove trovo ghiaccio», cioe' il caso peggiore della giornata.
    Una media direbbe una quota a cui non gela in nessun momento preciso.

    Le ore storte si saltano senza portarsi via il giorno: una lettura mancante
    fra ventiquattro non e' una giornata sconosciuta.
    """
    if not isinstance(hourly, dict):
        return {}

    stamps = hourly.get("time")
    values = hourly.get("freezing_level_height")
    if not isinstance(stamps, list) or not isinstance(values, list):
        return {}

    highest: dict[date, float] = {}
    for stamp, value in zip(stamps, values, strict=False):
        if not isinstance(stamp, str) or not isinstance(value, (int, float)):
            continue
        try:
            when = datetime.fromisoformat(stamp).date()
        except ValueError:
            continue
        current = highest.get(when)
        if current is None or value > current:
            highest[when] = float(value)

    return highest


def forecast(
    *,
    latitude: float,
    longitude: float,
    first: date,
    days: int = FORECAST_DAYS,
    opener=urllib.request.urlopen,
) -> list[DayWeather]:
    """Il meteo di una parete, da oggi in avanti (D281).

    [opener] si inietta perche' i test non devono uscire in rete: e' la stessa
    ragione per cui `GoogleVerifier` e' un protocollo.

    **Mai piu' di [FORECAST_DAYS]**: chiederne trenta darebbe venti giorni di
    numeri che nessuno guarda e che non varrebbero comunque niente.
    """
    days = max(1, min(days, FORECAST_DAYS))
    last = first + timedelta(days=days - 1)

    query = urllib.parse.urlencode(
        {
            "latitude": f"{latitude:.4f}",
            "longitude": f"{longitude:.4f}",
            "daily": ",".join(DAILY_FIELDS),
            "hourly": ",".join(HOURLY_FIELDS),
            "timezone": "auto",
            "start_date": first.isoformat(),
            "end_date": last.isoformat(),
        }
    )

    try:
        with opener(f"{OPEN_METEO_URL}?{query}", timeout=TIMEOUT_SECONDS) as answer:
            payload = json.loads(answer.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as failure:
        # **Nessun `catch` silenzioso**: il guasto risale e chi chiama lo
        # dichiara a chi guarda, invece di mostrare una previsione inventata.
        raise WeatherUnavailable(str(failure)) from failure

    daily = payload.get("daily")
    if not isinstance(daily, dict):
        raise WeatherUnavailable("risposta senza 'daily'")

    stamps = daily.get("time")
    if not isinstance(stamps, list):
        raise WeatherUnavailable("risposta senza giorni")

    freezing_by_day = _freezing_by_day(payload.get("hourly"))

    codes = daily.get("weather_code") or []
    maxima = daily.get("temperature_2m_max") or []
    minima = daily.get("temperature_2m_min") or []
    rain = daily.get("precipitation_sum") or []
    wind = daily.get("wind_speed_10m_max") or []
    bearing = daily.get("wind_direction_10m_dominant") or []

    out: list[DayWeather] = []
    for index, stamp in enumerate(stamps):
        if not isinstance(stamp, str):
            continue
        try:
            when = date.fromisoformat(stamp)
        except ValueError:
            continue

        code = _number(codes, index)
        direction = _number(bearing, index)
        out.append(
            DayWeather(
                day=when,
                code=int(code) if code is not None else None,
                temp_max=_number(maxima, index),
                temp_min=_number(minima, index),
                precipitation_mm=_number(rain, index),
                wind_kmh=_number(wind, index),
                wind_direction=int(direction) if direction is not None else None,
                freezing_level_m=freezing_by_day.get(when),
            )
        )

    return out

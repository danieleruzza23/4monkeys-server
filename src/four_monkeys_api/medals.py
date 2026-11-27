"""Le medaglie della carta Community (D688, D691).

**Dichiarate dal telefono e non verificabili qui** (R140): il server ne
controlla solo la forma, sull'elenco chiuso. Lo stesso elenco sta in
`apps/mobile/lib/domain/medals.dart` (`medalIds`), nello stesso ordine.
"""

from __future__ import annotations

from collections.abc import Iterable

MEDAL_IDS: tuple[str, ...] = (
    *(f"altitude_{meters}" for meters in range(2000, 9000, 1000)),
    "all_disciplines",
    "europe",
    "asia",
    "africa",
    "north_america",
    "south_america",
    "oceania",
    "antarctica",
    # D691, in coda: l'ordine di prima resta.
    "plan_b",
    "turned_back",
    "first_aid_kit",
    *(f"refuges_{count}" for count in (5, 15, 30)),
    *(f"bivouacs_{count}" for count in (3, 10)),
    *(f"partners_{count}" for count in (3, 5, 10)),
    *(f"streak_{days}" for days in (3, 5, 7)),
    "night_start",
    # D704, in coda: al posto dei rientri puntuali e dei check di rientro.
    "nick_of_time",
    "chicked",
)


def known_medals(values: Iterable[object]) -> tuple[str, ...]:
    """Le conosciute, nell'ordine dell'elenco.

    **Una sconosciuta si salta, non fa rifiutare il profilo** (D536): un'app
    piu' nuova con una medaglia in piu' perderebbe la carta a ogni giro.
    """
    given = {value for value in values if isinstance(value, str)}
    return tuple(medal for medal in MEDAL_IDS if medal in given)

"""Una via c2c che c'e' gia' da un'altra fonte (D918, regola di D903).

**Una via che c'e' gia' non entra come nuova**: le si aggiunge il link. Il
confronto propone, non decide: «sicuro» solo con nome quasi identico, stesso
luogo, quota e versante compatibili e **una sola** candidata; il resto e'
«dubbio» e lo sceglie l'Admin.
"""

from __future__ import annotations

import difflib
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from .c2c_import import Converted

_ROSE = ("N", "NE", "E", "SE", "S", "SW", "W", "NW")
SURE, DOUBT = 0.95, 0.80


def normalize(text: str) -> str:
    # Solo gli accenti cadono: un trattino tipografico (–) e' un separatore, non nulla.
    plain = "".join(
        c for c in unicodedata.normalize("NFKD", text or "") if not unicodedata.combining(c)
    )
    return " ".join(re.sub(r"[^a-z0-9]+", " ", plain.lower()).split())


@dataclass(frozen=True)
class ZoneRoute:
    route_id: str
    place: str
    wall: str
    name: str
    top: float | None
    aspect: str | None
    has_c2c: bool


@dataclass(frozen=True)
class Match:
    kind: str | None
    route_id: str | None
    label: str | None


NONE = Match(kind=None, route_id=None, label=None)


def load_zone_routes(path: Path) -> list[ZoneRoute]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [
        ZoneRoute(
            route_id=i["id"],
            place=p["nome"],
            wall=w["nome"],
            name=i["nome"],
            top=i.get("quotaMassima"),
            aspect=w.get("esposizione"),
            has_c2c=any(x.get("provider") == "camptocamp" for x in i.get("links", [])),
        )
        for p in data["luoghi"]
        for w in p["pareti"]
        for i in w["itinerari"]
    ]


def _ratio(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b).ratio() if a and b else 0.0


def _aspect_ok(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return True
    a, b = a.upper(), b.upper()
    if a not in _ROSE or b not in _ROSE:
        return a == b
    d = abs(_ROSE.index(a) - _ROSE.index(b))
    return min(d, 8 - d) <= 1


def _name_key(text: str) -> str:
    """Per il solo punteggio del nome: «Via Oppio» e «Oppio» sono la stessa via."""
    n = normalize(text)
    return n.removeprefix("via ")


def _same_wall(a: str, b: str) -> bool:
    """Stessa parete: uguale, o una contenuta nell'altra per parole intere (>= 4 caratteri)."""
    a, b = normalize(a), normalize(b)
    if not a or not b:
        return False
    if a == b:
        return True
    short, long_ = (a, b) if len(a) <= len(b) else (b, a)
    return len(short) >= 4 and f" {short} " in f" {long_} "


def _label(r: ZoneRoute) -> str:
    return f"{r.place} › {r.wall} › {r.name}"


def match(conv: Converted, c2c_title: str, routes: list[ZoneRoute]) -> Match:
    title = _name_key(c2c_title)
    place = normalize(conv.place or "")
    top = conv.route.get("quotaMassima")
    scored = []
    for r in routes:
        if r.has_c2c:
            continue
        wall = r.wall.split(" – ", 1)[1] if " – " in r.wall else r.wall
        score = max(_ratio(title, _name_key(r.name)), _ratio(title, _name_key(wall)))
        same_place = (
            bool(place) and (place == normalize(r.place) or place in normalize(r.wall))
        ) or _same_wall(conv.wall or "", wall)
        both_tops = top is not None and r.top is not None
        top_ok = not both_tops or abs(float(top) - float(r.top)) <= 40
        scored.append((score, same_place, top_ok, both_tops, _aspect_ok(conv.aspect, r.aspect), r))
    if not scored:
        return NONE
    sure = [s for s in scored if s[0] >= SURE and s[1] and s[2] and s[4]]
    if len(sure) == 1:
        r = sure[0][5]
        return Match(kind="sure", route_id=r.route_id, label=_label(r))
    score, same_place, top_ok, both_tops, _, r = max(scored, key=lambda s: s[0])
    if score >= DOUBT and (same_place or (both_tops and top_ok)):
        return Match(kind="doubt", route_id=r.route_id, label=_label(r))
    return NONE

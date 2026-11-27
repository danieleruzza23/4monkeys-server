"""Un documento c2c nel formato del pacchetto itinerari (D918, D427, D801, D596).

**Si tiene solo il dato di fatto** (D427): nessun campo di `locales` oltre al
titolo. **Nessun valore si deduce** (D268): c2c non da' un comune, e il luogo e'
la cima principale o l'area amministrativa, mai un comune dalle coordinate.
"""

from __future__ import annotations

from dataclasses import dataclass

LANGS = ("it", "fr", "de", "en")
DISCIPLINE_ACTIVITY = {
    "climbing": "rock_climbing",
    "ice_mixed": "snow_ice_mixed",
    "mountaineering": "mountain_climbing",
    "skialp": "skitouring",
}
# Su arrampicata e ghiaccio lo sviluppo e' il dislivello delle difficolta';
# su alpinismo e scialpinismo il dislivello in salita (D801 c).
_CLIMB = ("climbing", "ice_mixed")
# Versante italiano da orientations[0], tutti gli otto (D918).
_ASPECT_IT = {
    "N": "Nord",
    "NE": "Nord-est",
    "E": "Est",
    "SE": "Sud-est",
    "S": "Sud",
    "SW": "Sud-ovest",
    "W": "Ovest",
    "NW": "Nord-ovest",
}


def title_of(doc: dict) -> str:
    per = {loc.get("lang"): loc.get("title") for loc in doc.get("locales") or []}
    for lang in LANGS:
        if per.get(lang):
            return per[lang].strip()
    return next((v.strip() for v in per.values() if v), "")


def _main_summit(doc: dict) -> dict | None:
    for w in (doc.get("associations") or {}).get("waypoints", []):
        if (
            w.get("document_id") == doc.get("main_waypoint_id")
            and w.get("waypoint_type") == "summit"
        ):
            return w
    return None


def _number(v: object) -> float | None:
    return float(v) if isinstance(v, (int, float)) and v > 0 else None


def is_crag(doc: dict, discipline: str) -> bool:
    return discipline == "climbing" and doc.get("climbing_outdoor_type") in ("single", "bloc")


@dataclass(frozen=True)
class Converted:
    place: str | None
    wall: str
    aspect: str | None
    route: dict


def convert(doc: dict, discipline: str) -> Converted:
    summit = _main_summit(doc)
    peak = title_of(summit) if summit else None
    admin = sorted(
        {
            title_of(a)
            for a in doc.get("areas", [])
            if a.get("area_type") == "admin_limits" and title_of(a)
        }
    )
    place = peak or (" / ".join(admin) if admin else None)

    title = title_of(doc)
    prefix = (
        next(
            (
                loc.get("title_prefix")
                for loc in doc.get("locales") or []
                if loc.get("title_prefix")
            ),
            None,
        )
        or peak
    )
    climb = discipline in _CLIMB
    wall = (prefix or title) if climb else (f"{prefix} – {title}" if prefix else title)  # D596

    orient = doc.get("orientations") or []
    aspect = orient[0] if orient else None
    name = title if climb or aspect is None else _ASPECT_IT.get(aspect, title)

    required = {
        "climbing": doc.get("rock_required_rating"),
        "ice_mixed": doc.get("engagement_rating"),
    }.get(discipline)
    maximum = None if discipline == "skialp" else doc.get("global_rating")
    height = doc.get("height_diff_difficulties") if climb else doc.get("height_diff_up")
    top = _number(doc.get("elevation_max")) or _number((summit or {}).get("elevation"))

    route = {
        "nome": name,
        "gradoObbligatorio": required,
        "gradoMassimo": maximum,
        "spittatura": doc.get("equipment_rating"),
        "tiri": None,
        "sviluppo": _number(height),
        "lunghezzaKm": None,
        "pendioMassimo": None,
        "quotaMassima": top,
        "links": [
            {
                "provider": "camptocamp",
                "url": f"https://www.camptocamp.org/routes/{doc['document_id']}",
                "siteName": None,
            }
        ],
    }
    return Converted(place=place, wall=wall, aspect=aspect, route=route)

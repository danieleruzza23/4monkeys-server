"""Il clone di lavoro di Genesi-database sul VPS (D918).

**I byte stanno in un posto solo**: GitHub. Il server aggiunge in coda, fa un
commit e lo spinge; un push rifiutato riporta il clone dov'era, perche' una
via scritta su disco e non su GitHub sarebbe una via che nessun listino vede.
La chiave e' un percorso nell'ambiente (S8), mai nel repository.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from pathlib import Path

from .c2c_import import Converted

_ID = re.compile(r":(\d+)$")
_READ_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError)
_C2C_URL = "https://www.camptocamp.org/routes/"


class GenesiError(Exception):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason


def _c2c_ids(item: dict) -> list[str]:
    return [
        x["url"].rstrip("/").rsplit("/", 1)[1]
        for x in item.get("links", [])
        if x.get("provider") == "camptocamp"
    ]


class Genesi:
    def __init__(self, path: Path, ssh_key: Path | None, run=subprocess.run) -> None:
        self.path = path
        self._env = dict(os.environ)
        if ssh_key is not None:
            self._env["GIT_SSH_COMMAND"] = (
                f"ssh -i {shlex.quote(str(ssh_key))} -o IdentitiesOnly=yes"
            )
        self._run = run

    def _git(self, *args: str, reason: str = "git") -> str:
        done = self._run(
            ["git", *args], cwd=self.path, env=self._env, capture_output=True, text=True
        )
        if done.returncode != 0:
            raise GenesiError(reason, done.stderr.strip()[:500])
        return done.stdout

    def head(self) -> str:
        return self._git("rev-parse", "HEAD").strip()

    def pull(self) -> None:
        self._git("pull", "--ff-only", reason="pull")

    def zone_file(self, zone: str, discipline: str) -> Path:
        return self.path / "itinerari" / f"{zone}-{discipline}.json"

    def known_c2c_ids(self) -> set[str]:
        out: set[str] = set()
        for f in sorted((self.path / "itinerari").glob("*.json")):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                for place in data["luoghi"]:
                    for wall in place["pareti"]:
                        for item in wall["itinerari"]:
                            out.update(_c2c_ids(item))
            except _READ_ERRORS as exc:
                raise GenesiError("file", f"{f.name}: {exc!r}") from exc
        return out

    def _load(self, f: Path) -> dict:
        """Legge il file solo se si riscrive identico (D506): altrimenti il diff sarebbe enorme."""
        if not f.exists():
            raise GenesiError("file", f.name)
        try:
            text = f.read_bytes().decode("utf-8")
            data = json.loads(text)
        except _READ_ERRORS as exc:
            raise GenesiError("file", f"{f.name}: {exc!r}") from exc
        if json.dumps(data, ensure_ascii=False, indent=2) + "\n" != text:
            raise GenesiError("file", f"{f.name}: formato non riscrivibile")
        return data

    def _write(self, f: Path, data: dict) -> None:
        # Stessa forma dei file gia' su GitHub: LF, indent 2, newline finale (D506).
        with open(f, "w", encoding="utf-8", newline="\n") as out:
            json.dump(data, out, ensure_ascii=False, indent=2)
            out.write("\n")

    def append(self, zone: str, discipline: str, items: list[tuple[str, Converted]]) -> int:
        f = self.zone_file(zone, discipline)
        data = self._load(f)
        try:
            return self._append(f, data, zone, discipline, items)
        except _READ_ERRORS as exc:
            raise GenesiError("file", f"{f.name}: {exc!r}") from exc

    def _append(
        self, f: Path, data: dict, zone: str, discipline: str, items: list[tuple[str, Converted]]
    ) -> int:
        places = {p["nome"]: p for p in data["luoghi"]}
        seen: set[str] = set()
        top = 0
        country = None
        for p in data["luoghi"]:
            country = country or p.get("paese")
            for w in p["pareti"]:
                for i in w["itinerari"]:
                    seen.update(_c2c_ids(i))
                    m = _ID.search(i.get("id", ""))
                    top = max(top, int(m.group(1)) if m else 0)
        code = "-".join(zone.split("-")[:2])  # «IT-21-piemonte» → «IT-21»
        added = 0
        for c2c_id, conv in items:
            if c2c_id in seen:
                continue
            place_name = conv.place or "Da Camptocamp (non geolocalizzato su comune)"
            place = places.get(place_name)
            if place is None:
                # Ordine dei campi come nei file veri: lat e lon in coda.
                place = {
                    "nome": place_name,
                    "paese": country,
                    "pareti": [],
                    "lat": None,
                    "lon": None,
                }
                data["luoghi"].append(place)
                places[place_name] = place
            wall = next(
                (
                    w
                    for w in place["pareti"]
                    if w["nome"] == conv.wall and w["disciplina"] == discipline
                ),
                None,
            )
            if wall is None:
                wall = {
                    "nome": conv.wall,
                    "disciplina": discipline,
                    "esposizione": conv.aspect,
                    "itinerari": [],
                    "lat": None,
                    "lon": None,
                }
                place["pareti"].append(wall)
            top += 1
            wall["itinerari"].append(
                {"id": f"{code}:routes:routes-{discipline}:{top:04d}", **conv.route}
            )
            seen.add(c2c_id)
            added += 1
        if added:
            self._write(f, data)
        return added

    def has_route(self, zone: str, discipline: str, route_id: str) -> bool:
        """Vero se la via e' ancora nel file di zona (un id rinumerato non c'e' piu')."""
        f = self.zone_file(zone, discipline)
        data = self._load(f)
        try:
            return any(
                item.get("id") == route_id
                for place in data["luoghi"]
                for wall in place["pareti"]
                for item in wall["itinerari"]
            )
        except _READ_ERRORS as exc:
            raise GenesiError("file", f"{f.name}: {exc!r}") from exc

    def add_link(self, zone: str, discipline: str, route_id: str, c2c_id: str) -> bool:
        """Aggiunge il link c2c in coda ai `links` della via; falso se c'e' gia'."""
        f = self.zone_file(zone, discipline)
        data = self._load(f)
        try:
            for place in data["luoghi"]:
                for wall in place["pareti"]:
                    for item in wall["itinerari"]:
                        if item.get("id") != route_id:
                            continue
                        if c2c_id in _c2c_ids(item):
                            return False
                        item.setdefault("links", []).append(
                            {"provider": "camptocamp", "url": _C2C_URL + c2c_id, "siteName": None}
                        )
                        self._write(f, data)
                        return True
        except _READ_ERRORS as exc:
            raise GenesiError("file", f"{f.name}: {exc!r}") from exc
        raise GenesiError("file", f"{route_id} non in {f.name}")

    def discard_changes(self) -> None:
        """Toglie file modificati e nuovi non committati: un guasto a meta' non lascia mezzi file."""
        self._git("checkout", "--", ".")
        self._git("clean", "-fd", "itinerari")

    def commit_and_push(self, message: str) -> str:
        start = self.head()
        try:
            self._git("add", "-A")
            self._git("commit", "-m", message)
            self._git("push", "origin", "HEAD", reason="push")
        except GenesiError as exc:
            try:
                self._git("reset", "--hard", start)
            except GenesiError as back:
                # Il guasto originale non si perde dietro quello del ritorno.
                raise GenesiError(exc.reason, f"{exc}; ritorno a {start} fallito: {back}") from exc
            raise
        return self.head()

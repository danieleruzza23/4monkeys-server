"""Il giro delle vie nuove e lo scarico delle scelte (D918).

**Un giro alla volta** (lock) e **al piu' uno a settimana** se nessuno lo
chiede: innescato da una richiesta come la scopa (D203), ma in un thread,
perche' dura minuti. **Il guasto di un'area non e' il silenzio delle altre**
(D372): ogni area fallita finisce nell'esito col suo motivo. Il giro non
chiude mai «in corso»: un errore inatteso e' scritto nell'esito e rilanciato.
"""

from __future__ import annotations

import json
import threading
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

from .c2c_client import C2CError
from .c2c_import import DISCIPLINE_ACTIVITY, convert, is_crag, title_of
from .c2c_match import NONE, ZoneRoute, load_zone_routes, match
from .genesi import GenesiError

_AREAS = Path(__file__).parent / "data" / "c2c_zone_areas.json"
_LOCK = threading.Lock()
_READ_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError)
# Un documento c2c malformato: si salta lui, non il giro (D372). Elenco esplicito.
_BAD_DOC = (KeyError, TypeError, ValueError, AttributeError)
_BAD_DOC_IDS_MAX = 10


class ScanRunning(Exception):
    """Un giro e' in corso: lo scarico non aspetta in silenzio (D372)."""


def load_areas() -> dict:
    return json.loads(_AREAS.read_text(encoding="utf-8"))


def is_running() -> bool:
    return _LOCK.locked()


class Scanner:
    def __init__(self, store, client, genesi, areas: dict, clock: Callable[[], datetime]) -> None:
        self.store, self.client, self.genesi, self.areas, self.clock = (
            store,
            client,
            genesi,
            areas,
            clock,
        )

    def due(
        self,
        week: timedelta = timedelta(days=7),
        stale: timedelta = timedelta(hours=2),
        retry: timedelta = timedelta(hours=1),
    ) -> bool:
        """Mai fatto; in errore da un'ora (non a ogni richiesta); «in corso» da troppo; o di una settimana."""
        if is_running():
            return False
        last = self.store.last_c2c_scan()
        if last is None:
            return True
        outcome = last.get("outcome")
        started = datetime.fromisoformat(last["started_at"])
        if outcome and outcome.get("error"):
            return started <= self.clock() - retry
        if last.get("finished_at") is None:
            return started <= self.clock() - stale  # processo morto a meta' giro
        return started <= self.clock() - week

    def start_in_background(self) -> bool:
        if not _LOCK.acquire(blocking=False):
            return False

        def work() -> None:
            try:
                self._run_locked()
            finally:
                _LOCK.release()

        threading.Thread(target=work, name="c2c-scan", daemon=True).start()
        return True

    def run(self) -> dict:
        with _LOCK:
            return self._run_locked()

    def _run_locked(self) -> dict:
        scan_id = self.store.start_c2c_scan(now=self.clock())
        outcome: dict = {
            "new": 0,
            "discarded": 0,
            "failed": {},
            "bad_docs": 0,
            "bad_doc_ids": [],
            "ambiguous": sorted(self.areas.get("ambiguous", {})),
            "error": None,
        }
        try:
            self._scan(outcome)
        except GenesiError as error:
            outcome["error"] = f"genesi_{error.reason}"
        except Exception as error:
            # Il giro si chiude comunque (mai «in corso» per sempre); l'errore sale.
            outcome["error"] = type(error).__name__
            try:
                self.store.finish_c2c_scan(scan_id, now=self.clock(), outcome=outcome)
            except Exception as finish_error:
                # L'errore vero resta quello che sale; il secondo gli e' agganciato.
                raise error from finish_error
            raise
        self.store.finish_c2c_scan(scan_id, now=self.clock(), outcome=outcome)
        return outcome

    def _scan(self, outcome: dict) -> None:
        self.genesi.pull()
        known = self.genesi.known_c2c_ids() | self.store.known_c2c_candidate_ids()
        zone_cache: dict[tuple[str, str], list[ZoneRoute]] = {}
        for area_id, zone in sorted(self.areas.get("areas", {}).items()):
            for discipline, activity in DISCIPLINE_ACTIVITY.items():
                try:
                    docs = self.client.list_routes(area_id, activity)
                except C2CError as error:
                    outcome["failed"][area_id] = f"{error.reason} ({discipline})"
                    continue  # D372: le altre discipline e le altre aree vanno avanti
                fresh = []
                for d in docs:
                    try:
                        if str(d["document_id"]) not in known:
                            fresh.append(d)
                    except _BAD_DOC:
                        self._bad_doc(outcome, d)
                if not fresh:
                    continue
                key = (zone, discipline)
                if key not in zone_cache:
                    try:
                        zone_cache[key] = load_zone_routes(self.genesi.zone_file(zone, discipline))
                    except _READ_ERRORS:
                        outcome["failed"][area_id] = f"file ({discipline})"
                        continue
                rows = []
                for d in fresh:
                    try:
                        cid = str(d["document_id"])
                        if cid in known:  # doppione dentro lo stesso elenco
                            continue
                        crag = is_crag(d, discipline)
                        found = NONE if crag else self._match(d, discipline, zone_cache[key])
                        row = {
                            "c2c_id": cid,
                            "zone": zone,
                            "discipline": discipline,
                            "title": title_of(d),
                            "route_type": d.get("climbing_outdoor_type"),
                            "state": "discarded" if crag else "new",
                            "reason": "crag" if crag else None,
                            "match_kind": found.kind,
                            "match_route_id": found.route_id,
                            "match_label": found.label,
                        }
                    except _BAD_DOC:
                        self._bad_doc(outcome, d)
                        continue
                    rows.append(row)
                    known.add(cid)
                self.store.add_c2c_candidates(rows, now=self.clock())
                outcome["new"] += sum(r["state"] == "new" for r in rows)
                outcome["discarded"] += sum(r["state"] == "discarded" for r in rows)

    @staticmethod
    def _bad_doc(outcome: dict, d: object) -> None:
        """Conta il documento malformato e ne tiene l'id (al piu' 10)."""
        outcome["bad_docs"] += 1
        raw = d.get("document_id") if isinstance(d, dict) else None
        if raw is not None and len(outcome["bad_doc_ids"]) < _BAD_DOC_IDS_MAX:
            outcome["bad_doc_ids"].append(str(raw))

    @staticmethod
    def _match(d: dict, discipline: str, routes: list[ZoneRoute]):
        try:
            conv = convert(d, discipline)
        except ValueError:
            # Senza versante (D268) lo scarico la rifiutera' col suo motivo: qui nessun abbinamento.
            return NONE
        return match(conv, title_of(d), routes)

    def import_selected(
        self, ids: list[str], *, by: str, reason: str, link: tuple[str, ...] | list[str] = ()
    ) -> dict:
        # Da trattare: ids unione link. Un id in `link` si collega, uno solo in `ids`
        # si aggiunge; un id in entrambi: vince il link. Nessun id sparisce (D372).
        link_ids = set(link)
        requested = list(dict.fromkeys([*ids, *link]))
        stored = {r["c2c_id"]: r for r in self.store.c2c_candidates("new")}
        wanted = {i: stored[i] for i in requested if i in stored}
        refused: dict[str, str] = {i: "not_new" for i in requested if i not in stored}
        if not _LOCK.acquire(blocking=False):
            raise ScanRunning
        try:
            return self._import_locked(wanted, link_ids, refused, by=by, reason=reason)
        finally:
            _LOCK.release()

    def _import_locked(
        self, wanted: dict, link_ids: set[str], refused: dict[str, str], *, by: str, reason: str
    ) -> dict:
        self.genesi.pull()
        groups: dict[tuple[str, str], list] = defaultdict(list)
        links: list[tuple[dict, str]] = []
        for cid, row in wanted.items():
            if cid in link_ids:
                if not row.get("match_route_id"):
                    refused[cid] = "no_match"
                    continue
                if not self.genesi.has_route(row["zone"], row["discipline"], row["match_route_id"]):
                    refused[cid] = "match_gone"  # la via abbinata non c'e' piu': solo questa riga
                    continue
                links.append((row, cid))
                continue
            try:
                conv = convert(self.client.route(cid), row["discipline"])
            except C2CError as error:
                refused[cid] = error.reason
                continue
            except ValueError as error:  # es. no_aspect (D268)
                refused[cid] = str(error) if str(error) == "no_aspect" else "bad_doc"
                continue
            except _BAD_DOC:
                refused[cid] = "bad_doc"
                continue
            groups[(row["zone"], row["discipline"])].append((cid, conv))
        imported = [cid for items in groups.values() for cid, _ in items]
        linked = [cid for _, cid in links]
        if not imported and not linked:
            return {"imported": 0, "linked": 0, "commit": None, "refused": refused}
        written = 0
        try:
            for (zone, discipline), items in groups.items():
                written += self.genesi.append(zone, discipline, items)
            for row, cid in links:
                written += self.genesi.add_link(
                    row["zone"], row["discipline"], row["match_route_id"], cid
                )
        except Exception:
            # Qualunque guasto dopo la prima scrittura: niente mezzi file, poi l'errore sale.
            self.genesi.discard_changes()
            raise
        sha = (
            self.genesi.commit_and_push(
                f"itinerari: {len(imported)} vie c2c, {len(linked)} link dalla console "
                f"(D918) - {reason}"
            )
            if written
            else None
        )

        now = self.clock()
        if imported:
            self.store.decide_c2c(imported, state="imported", by=by, now=now, commit=sha)
        if linked:
            self.store.decide_c2c(linked, state="linked", by=by, now=now, commit=sha)
        return {
            "imported": len(imported),
            "linked": len(linked),
            "commit": sha,
            "refused": refused,
        }

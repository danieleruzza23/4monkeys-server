"""L'API pubblica di Camptocamp, per il giro delle vie nuove (D918).

**Il trasporto si inietta**: i test non escono mai in rete, e il server vero usa
`urllib_fetch`. Ogni guasto diventa `C2CError` con un motivo che la console
mostra: un timeout taciuto sarebbe un'area che sembra senza vie nuove.
"""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable

BASE = "https://api.camptocamp.org"
PAGE = 100
UA = {"User-Agent": "4monkeys-catalog"}


class C2CError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


Fetch = Callable[[str], bytes]


def urllib_fetch(url: str) -> bytes:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=40) as r:
            return r.read()
    except urllib.error.HTTPError as error:
        raise C2CError(f"http_{error.code}") from error
    # IncompleteRead & co. non sono OSError: senza questo ferma tutto il giro.
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as error:
        raise C2CError("network") from error


class C2CClient:
    def __init__(self, fetch: Fetch, pause: Callable[[], None] = lambda: time.sleep(0.3)) -> None:
        self._fetch = fetch
        self._pause = pause

    def _json(self, url: str) -> dict:
        body = self._fetch(url)
        try:
            data = json.loads(body)
        except ValueError as error:
            raise C2CError("bad_json") from error
        if not isinstance(data, dict):
            raise C2CError("bad_json")
        return data

    def list_routes(self, area_id: str, activity: str) -> list[dict]:
        out: list[dict] = []
        offset = 0
        while True:
            page = self._json(
                f"{BASE}/routes?a={area_id}&act={activity}&limit={PAGE}&offset={offset}"
            )
            docs = page.get("documents")
            total = page.get("total", 0)
            if not isinstance(docs, list) or not isinstance(total, int):
                raise C2CError("bad_json")
            out += docs
            offset += PAGE
            if not docs or offset >= total:
                return out
            self._pause()

    def route(self, c2c_id: str) -> dict:
        doc = self._json(f"{BASE}/routes/{c2c_id}")
        self._pause()
        return doc

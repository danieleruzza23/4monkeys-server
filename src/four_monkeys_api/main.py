"""Punto d'ingresso per uvicorn.

    uvicorn four_monkeys_api.main:app --host 0.0.0.0 --port 8000

`--host 0.0.0.0` e non `127.0.0.1` perche' in F3 il server sta sul portatile e
il telefono lo raggiunge sulla stessa Wi-Fi (D68). E' anche il motivo per cui
questa riga non va copiata il giorno del deploy pubblico senza pensarci: li'
davanti ci vuole un reverse proxy con TLS, e senza TLS i gettoni di sessione
viaggiano in chiaro.
"""

from __future__ import annotations

from .access_log import quiet_access_log
from .app import create_app

quiet_access_log()
app = create_app()

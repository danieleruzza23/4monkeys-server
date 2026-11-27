"""Punto d'ingresso della console, **separato da quello dell'app** (D55, D370).

    uvicorn four_monkeys_api.admin_main:app --host 127.0.0.1 --port 8001

**`127.0.0.1` e non `0.0.0.0`**, al contrario di `main.py`: quello deve essere
raggiungibile dal telefono sulla stessa Wi-Fi (D68), questo no — la console si
usa da un browser sulla macchina che la serve, o da dietro un reverse proxy che
decide chi ci arriva. Esporla sulla rete locale «per comodita' di prova»
metterebbe la superficie piu' preziosa (R17) sulla stessa Wi-Fi di un rifugio.

Due processi e due porte, non un `prefix` sullo stesso: e' quel che rende
**impossibile** che l'API dell'utente serva una rotta di amministrazione, invece
di renderlo solo improbabile.

Il giorno del deploy: host diverso, TLS davanti, e **nessuna delle due
applicazioni sullo stesso dominio dell'altra**. Senza TLS i gettoni viaggiano in
chiaro, e qui un gettone vale la piattaforma.
"""

from __future__ import annotations

from .admin_app import create_admin_app

app = create_admin_app()

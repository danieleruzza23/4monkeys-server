"""Quel che vale per **tutte** le prove di questo servizio.

**Una prova non deve poter leggere il `.env` della macchina che la esegue**, e
questo file esiste per impedirlo. Il seme dei listini (D403, D404) legge
`Path.cwd() / ".env"` all'avvio dell'applicazione: girando dentro
`services/api` quel file c'e', e' vero, e cambia il giorno che qualcuno
pubblica un pacchetto davvero. Cinque prove sui cataloghi sono diventate rosse
proprio cosi' — non per un difetto loro, ma perche' una voce `icons` era stata
aggiunta al `.env` la sera prima.

**Il difetto non era del singolo test**, e per questo la correzione sta qui e
non in nove punti: qualunque prova futura che avvii l'applicazione avrebbe lo
stesso problema, e nessuno si ricorderebbe di questo caso al momento di
scriverla.
"""

from __future__ import annotations

import collections.abc as _abc
import os

import pytest


@pytest.fixture(autouse=True)
def _senza_env_della_macchina(
    tmp_path_factory: pytest.TempPathFactory,
) -> _abc.Iterator[None]:
    """Sposta la directory di lavoro dove **non c'e' nessun `.env`**.

    `autouse`: vale senza che nessuno se la ricordi, che e' il punto — una
    protezione da chiedere esplicitamente protegge solo chi gia' sapeva.

    Si sposta la `cwd` invece di svuotare l'ambiente perche' e' **esattamente**
    cio' che il codice guarda (`Path.cwd() / ENV_FILE`): una variabile
    d'ambiente vera ha ancora la precedenza, e quella la scrive il test.
    """
    dove = tmp_path_factory.mktemp("senza-env")
    prima = os.getcwd()
    os.chdir(dove)
    try:
        yield
    finally:
        os.chdir(prima)

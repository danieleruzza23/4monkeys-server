"""I parametri di piattaforma che la console governa (`platform_configure`, D614).

**Elenco chiuso**: una chiave che non e' qui non si scrive, e la console non
inventa parametri da esporre (D405). Ognuno porta i suoi estremi: la console
non e' il posto dove scoprire che 0 ferma tutto.

**L'ambiente e' il seme**: vale finche' nessuno ha scritto dalla console, poi
decide la riga in `platform_parameters` (come D403 per i rifugi, ma senza
copiare niente all'avvio: chi legge prova la riga e ripiega sull'ambiente).
"""

from __future__ import annotations

#: Il tetto globale ai magic link non usati in 15 minuti (R91, D613).
MAGIC_LINK_GLOBAL_MAX = "magic_link_global_max"

#: Quante persone conta al piu' una cordata nell'affollamento (D640).
CROWDING_PARTY_MAX = "crowding_party_max"

#: Quante uscite nuove condivide un autore in un giorno UTC (D640).
SHARES_PER_DAY = "shares_per_day"

#: Il formato del codice d'accesso per email (D687): un numero di `CODE_FORMATS`.
LOGIN_CODE_FORMAT = "login_code_format"

#: Quanti codici sbagliati, tutti gli indirizzi insieme, in 15 minuti (D687).
LOGIN_CODE_FAILURES_MAX = "login_code_failures_max"

#: Il file piu' grande che l'app importa, in MB (D703 (14)): un archivio di
#: 10.000 uscite sta in 20-50 MB, il resto e' margine per le foto.
IMPORT_FILE_MAX_MB = "import_file_max_mb"
IMPORT_FILE_MAX_MB_SEED = 200

#: Quanto puo' occupare una zona di mappa scompattata, in MB (D703 (14)).
MAP_ZONE_MAX_MB = "map_zone_max_mb"
MAP_ZONE_MAX_MB_SEED = 1024

#: Se i limiti del piano Base valgono (D869): 0 spento, tutti come Pro; 1
#: acceso, vale D745. Spento finche' lo store non vende l'abbonamento.
PRO_PLAN_ENFORCED = "pro_plan_enforced"
PRO_PLAN_ENFORCED_SEED = 0

#: I formati del codice: valore scritto -> (alfabeto, lunghezza). `None` come
#: alfabeto e' il gettone da 256 bit di prima (D69). **L'alfabeto non ha
#: I, L, O, U** (Crockford): chi legge 0 e O, 1 e l da una mail sbaglia.
TOKEN = None
DIGITS = "0123456789"
ALNUM = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_FORMATS: dict[int, tuple[str | None, int]] = {
    1: (TOKEN, 43),
    2: (DIGITS, 6),
    3: (DIGITS, 8),
    4: (ALNUM, 6),
    5: (ALNUM, 8),
}

#: I nomi dei valori ammessi, per i parametri che sono una scelta e non una
#: misura: la console mostra un elenco, non un numero da indovinare.
CHOICES: dict[str, dict[int, str]] = {
    LOGIN_CODE_FORMAT: {1: "token", 2: "digits6", 3: "digits8", 4: "alnum6", 5: "alnum8"},
    PRO_PLAN_ENFORCED: {0: "plan_off", 1: "plan_on"},
}

#: Chiave -> (minimo, massimo) ammessi.
BOUNDS: dict[str, tuple[int, int]] = {
    # Il massimo e' dieci volte il seme (2000): oltre, il tetto di R91 e'
    # spento senza dirlo.
    MAGIC_LINK_GLOBAL_MAX: (1, 20_000),
    # Due: una cordata e' almeno due persone. Oltre cento non e' una cordata.
    CROWDING_PARTY_MAX: (2, 100),
    # Zero chiuderebbe la condivisione a tutti senza dirlo a nessuno.
    SHARES_PER_DAY: (1, 100),
    LOGIN_CODE_FORMAT: (min(CODE_FORMATS), max(CODE_FORMATS)),
    # Dieci: meno fermerebbe l'accesso per email a ogni mattina di refusi.
    LOGIN_CODE_FAILURES_MAX: (10, 20_000),
    # Cinquanta (D708): un archivio di 10.000 uscite sta in 20-50 MB, sotto
    # non rientra piu'. Due GB: oltre, il telefono finisce la memoria prima
    # di leggerlo.
    IMPORT_FILE_MAX_MB: (50, 2000),
    # Cinquanta: una zona piccola con le sue ombre. Otto GB: oltre, il disco.
    MAP_ZONE_MAX_MB: (50, 8000),
    PRO_PLAN_ENFORCED: (0, 1),
}

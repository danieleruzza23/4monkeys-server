"""Il Markdown ristretto degli avvisi della piattaforma (D725).

**Una specifica in due copie**: questa e `apps/mobile/lib/domain/announcement_markdown.dart`.
Le tiene uguali `docs/fixtures/announcement-markdown.json`, letta dai test di
entrambe. Si cambia una, si cambia l'altra **e** la fixture.

Si riconoscono paragrafi, `**grassetto**`, `*corsivo*`, blocchi ```` ``` ````,
`[etichetta](https://...)` e la riga `![](immagine)`. **Tutto il resto resta
testo letterale**: nessun HTML, nessun interprete. Il server rifiuta un corpo con
problemi; l'app lo mostra comunque, con i link scartati come testo.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_CHARS = 4000
MAX_LINKS = 5
IMAGE_LINE = "![](immagine)"
FENCE = "```"

#: Gli accorciatori: nascondono dove porta il link, cioe' quel che il dialogo
#: dell'app deve mostrare (D725e).
SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
    }
)

LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan")

#: I caratteri che girano il testo a schermo: un link che si legge al contrario.
_BIDI = frozenset(chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)))
_HTML = re.compile(r"</?[A-Za-z]")
_NUMERIC_LABEL = re.compile(r"^(0x[0-9a-f]+|[0-9]+)$")
#: **ASCII**, come in Dart: senza, `IGNORECASE` prende `ſ` per una `s`. Il
#: percorso esclude lo spazio di `_SPACE`, non il `\S` di ciascun motore.
_ADDRESS_LABEL = re.compile(
    r"^(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/[^ \t\n\r\x0b\x0c]*)?$", re.IGNORECASE | re.ASCII
)
_SCHEME_PREFIX = re.compile(r"^https?://", re.IGNORECASE | re.ASCII)
#: Un'etichetta di host: lettere, cifre, trattini non ai bordi.
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
_URL_SPACE = " \t\n"
#: **Lo spazio, uno solo per le due copie**: `str.strip()` e `trim()` di Dart
#: non concordano (`\x1c`, `﻿`).
_SPACE = " \t\n\r\x0b\x0c"
#: Una recinzione apre anche con il nome del linguaggio, che si ignora.
_FENCE_OPEN = re.compile(r"^```[A-Za-z0-9_+-]+$")


@dataclass(frozen=True, slots=True)
class Document:
    blocks: list[dict]
    problems: list[str]


def _is_control(ch: str) -> bool:
    code = ord(ch)
    return (code < 0x20 and ch not in "\n\t") or 0x7F <= code <= 0x9F


def _bare(host: str) -> str:
    return host.removeprefix("www.")


def _authority(url: str) -> str:
    rest = url[len("https://") :]
    end = len(rest)
    for mark in "/?#":
        at = rest.find(mark)
        if at != -1 and at < end:
            end = at
    return rest[:end]


def link_problem(url: str) -> str | None:
    """Perche' questo link non si apre, o `None`. **L'ordine dei controlli e'
    la specifica**: uguale in Dart, o la fixture lo dice."""
    if not url.startswith("https://"):
        return "scheme"
    authority = _authority(url)
    if "@" in authority:
        return "userinfo"
    if authority.startswith("["):
        return "ip"
    host = authority
    if ":" in authority:
        host, port = authority.rsplit(":", 1)
        if port != "443":
            return "port"
    if not host:
        return "host"
    if any(ord(ch) > 0x7F for ch in host):
        return "non_ascii"
    host = host.lower()
    labels = host.split(".")
    if any(label.startswith("xn--") for label in labels):
        return "punycode"
    if host == "localhost" or host.endswith(LOCAL_SUFFIXES):
        return "local"
    if "" in labels:
        return "host"
    if not all(_HOST_LABEL.fullmatch(label) for label in labels):
        return "host"
    if all(_NUMERIC_LABEL.match(label) for label in labels):
        return "ip"
    if "." not in host:
        return "host"
    if _bare(host) in SHORTENERS:
        return "shortener"
    return None


def _url_end(text: str, start: int) -> int:
    """Dove chiude il `)` di un link: le parentesi bilanciate nell'URL restano dentro.
    `-1` se uno spazio o la fine del testo arriva prima."""
    depth = 0
    for j in range(start, len(text)):
        c = text[j]
        if c in _URL_SPACE:
            return -1
        if c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                return j
            depth -= 1
    return -1


def _padded(inner: str) -> bool:
    """Grassetto e corsivo non si aprono con uno spazio ai bordi: `2 * 3 * 4` resta testo."""
    return inner[0] in _SPACE or inner[-1] in _SPACE


def _host_of(url: str) -> str:
    return _authority(url).rsplit(":", 1)[0].lower()


def _label_problem(label: str, url: str) -> str | None:
    """Un'etichetta che ha l'aspetto di un indirizzo deve nominare lo stesso host."""
    text = label.strip(_SPACE)
    if not _ADDRESS_LABEL.match(text):
        return None
    shown = _SCHEME_PREFIX.sub("", text).split("/", 1)[0].lower()
    return None if _bare(shown) == _bare(_host_of(url)) else "label_host"


def _inline(text: str, problems: list[str], links: list[int]) -> list[dict]:
    spans: list[dict] = []
    plain: list[str] = []

    def flush() -> None:
        if plain:
            spans.append({"kind": "plain", "text": "".join(plain)})
            plain.clear()

    i = 0
    n = len(text)
    while i < n:
        if text.startswith("[", i):
            close = text.find("](", i + 1)
            if close != -1:
                label = text[i + 1 : close]
                end = _url_end(text, close + 2)
                if end != -1 and label and not any(c in "[]\n" for c in label):
                    url = text[close + 2 : end]
                    if url and not any(c in _URL_SPACE for c in url):
                        flush()
                        problem = link_problem(url) or _label_problem(label, url)
                        spans.append(
                            {"kind": "link", "text": label, "url": url, "problem": problem}
                        )
                        links[0] += 1
                        if problem is not None:
                            problems.append(f"link:{problem}")
                        i = end + 1
                        continue
            plain.append("[")
            i += 1
            continue
        if text.startswith("**", i):
            end = text.find("**", i + 2)
            inner = text[i + 2 : end] if end != -1 else ""
            if (
                end != -1
                and inner
                and "*" not in inner
                and "\n" not in inner
                and not _padded(inner)
            ):
                flush()
                spans.append({"kind": "bold", "text": inner})
                i = end + 2
                continue
            plain.append("**")
            i += 2
            continue
        if text[i] == "*":
            end = text.find("*", i + 1)
            inner = text[i + 1 : end] if end != -1 else ""
            if end != -1 and inner and "\n" not in inner and not _padded(inner):
                flush()
                spans.append({"kind": "italic", "text": inner})
                i = end + 1
                continue
            plain.append("*")
            i += 1
            continue
        plain.append(text[i])
        i += 1
    flush()
    return spans


def parse(source: str) -> Document:
    problems: list[str] = []
    text = source.replace("\r\n", "\n").replace("\r", "\n")
    if len(text) > MAX_CHARS:
        problems.append("too_long")
    if any(_is_control(c) for c in text):
        problems.append("control_char")
    if any(c in _BIDI for c in text):
        problems.append("bidi")
    text = "".join(c for c in text if not _is_control(c) and c not in _BIDI)
    # Vuoto **dopo** aver tolto controlli e bidi: un corpo di soli controlli e' vuoto.
    if not text.strip(_SPACE):
        problems.append("empty")

    blocks: list[dict] = []
    paragraph: list[str] = []
    images = 0
    links = [0]

    def close_paragraph() -> None:
        if paragraph:
            joined = "\n".join(paragraph)
            if _HTML.search(joined):
                problems.append("html")
            blocks.append({"type": "paragraph", "spans": _inline(joined, problems, links)})
            paragraph.clear()

    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        bare = line.strip(_SPACE)
        if bare == FENCE or _FENCE_OPEN.match(bare):
            close_paragraph()
            body: list[str] = []
            i += 1
            while i < len(lines) and lines[i].strip(_SPACE) != FENCE:
                body.append(lines[i])
                i += 1
            i += 1  # la chiusura, o la fine del testo
            blocks.append({"type": "code", "text": "\n".join(body)})
            continue
        if bare == IMAGE_LINE:
            close_paragraph()
            images += 1
            if images == 1:
                blocks.append({"type": "image"})
            else:
                problems.append("too_many_images")
            i += 1
            continue
        if bare == "":
            close_paragraph()
        else:
            paragraph.append(line)
        i += 1
    close_paragraph()

    if links[0] > MAX_LINKS:
        problems.append("too_many_links")
    return Document(blocks=blocks, problems=list(dict.fromkeys(problems)))

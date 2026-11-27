"""Un'azienda pubblica in Vetrina dall'app (D832).

**Ogni scrittura rilegge il registro** (S1, D832c): chi e' l'azienda lo dice
`company_tag_for_email` a ogni richiesta, e `may_publish` lo riconferma — una
sessione aperta prima di un passaggio di mano non pubblica a nome di nessuno.
Le vetrine permesse si rileggono anch'esse a ogni scrittura (D832e).

**Un'azienda tocca solo le righe col suo tag** (D832f): il controllo sta nello
store, nella stessa transazione che scrive.

**Le immagini le ridisegna e le nomina il server** (D832g): JPEG o PNG dalla
firma, poi decodificate e ricodificate in JPEG come gli avvisi (D725f) —
**niente metadati, GPS compreso**, e al telefono arriva solo quel che Pillow ha
saputo disegnare. Il nome e' l'impronta della copia. Niente SVG (D443).
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from base64 import b64decode
from binascii import Error as BinasciiError
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Response, status
from pydantic import BaseModel, Field, field_validator

from . import showcase
from .announcement_image import BadImage, reencode
from .companies import company_tag_for_email, may_publish
from .config import Settings
from .store import Store, User

#: I byte di un'immagine, prima del base64. Stesso ordine di grandezza delle
#: foto della Community: un argine, non una misura di qualita'. Il tetto dei
#: lati e' quello di `reencode`.
MAX_IMAGE_BYTES = 1_000_000

#: Un numero che si ordina o si mostra: un argine, non un calendario.
_MAX_POSITION = 1_000_000

#: La firma dei formati accettati, e l'estensione che ne segue.
_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xd8\xff", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
)


def _id(value: str) -> str:
    """Un id che finisce in un URL: niente separatori, niente spazi."""
    if not value or len(value) > 64 or any(c in value for c in "/\\ ?#%") or value in (".", ".."):
        raise ValueError("bad_id")
    return value


class CompanyCategoryIn(BaseModel):
    """Una pastiglia creata da un'azienda (D832f). **Senza `logo`**: i disegni
    arrivano dal set dell'Admin (D305), un'azienda non ne porta."""

    kind: str = Field(min_length=1, max_length=32)
    label: str = Field(min_length=1, max_length=120)
    position: int = Field(default=0, ge=-_MAX_POSITION, le=_MAX_POSITION)

    @field_validator("kind")
    @classmethod
    def _known_kind(cls, value: str) -> str:
        if value not in showcase.KINDS:
            raise ValueError("unknown_kind")
        return value


class CompanyItemIn(BaseModel):
    """Una voce pubblicata da un'azienda. **Rimanda, non racconta** (D412c)."""

    kind: str = Field(min_length=1, max_length=32)
    category_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    link: str = Field(min_length=1, max_length=2000)
    subtitle: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    author: str | None = Field(default=None, max_length=200)
    year: int | None = Field(default=None, ge=0, le=9999)
    published_on: str | None = Field(default=None, max_length=40)
    #: **In centesimi** (D440d).
    price: int | None = Field(default=None, ge=0)
    seats: int | None = Field(default=None, ge=0)
    taken_seats: int | None = Field(default=None, ge=0)
    starts_at: str | None = Field(default=None, max_length=40)
    ends_at: str | None = Field(default=None, max_length=40)
    places: list[Annotated[str, Field(max_length=200)]] = Field(default_factory=list, max_length=20)
    position: int = Field(default=0, ge=-_MAX_POSITION, le=_MAX_POSITION)
    #: I byte dell'immagine, in base64. **Assente = quella di prima resta**;
    #: per toglierla c'e' [remove_image].
    image_data: str | None = Field(default=None, max_length=1_400_000)
    remove_image: bool = False

    @field_validator("kind")
    @classmethod
    def _known_kind(cls, value: str) -> str:
        if value not in showcase.KINDS:
            raise ValueError("unknown_kind")
        return value

    @field_validator("link")
    @classmethod
    def _openable(cls, value: str) -> str:
        """**Il link si valida scrivendo** (D440b), come dalla console."""
        try:
            return showcase.check_link(value)
        except showcase.BadLink as error:
            raise ValueError(str(error)) from error

    @field_validator("places")
    @classmethod
    def _no_separator(cls, value: list[str]) -> list[str]:
        if any(";" in place for place in value):
            raise ValueError("semicolon_in_place")
        return value


class CompanyCategoryOut(BaseModel):
    id: str
    kind: str
    label: str
    enabled: bool
    order: int = 0


class CompanyItemOut(BaseModel):
    id: str
    kind: str
    categoryId: str
    title: str
    link: str
    subtitle: str | None = None
    description: str | None = None
    image: str | None = None
    imageSha256: str | None = None
    author: str | None = None
    year: int | None = None
    publishedAt: str | None = None
    price: int | None = None
    seats: int | None = None
    takenSeats: int | None = None
    startsAt: str | None = None
    endsAt: str | None = None
    places: list[str] = []
    order: int = 0
    enabled: bool


class CompanyShowcaseOut(BaseModel):
    """Quel che un'azienda ha pubblicato, **ritirato compreso**, e dove puo'."""

    tag: str
    name: str
    kinds: list[str]
    categories: list[CompanyCategoryOut]
    items: list[CompanyItemOut]


def image_name_of(data: bytes) -> tuple[str, str]:
    """Nome e impronta di un'immagine. Solleva `ValueError` se il formato non
    e' fra quelli accettati — **dalla firma, non dall'estensione dichiarata**."""
    for signature, extension in _SIGNATURES:
        if data.startswith(signature):
            digest = hashlib.sha256(data).hexdigest()
            return f"{digest}{extension}", digest
    raise ValueError("bad_image")


def _write_image(folder: str, name: str, data: bytes) -> None:
    """Scrive in un passo solo: un file a meta' sarebbe servito a ogni telefono."""
    root = Path(folder)
    root.mkdir(parents=True, exist_ok=True)
    target = root / showcase.check_image_name(name)
    if target.is_file():
        return  # Stessa impronta, stessi byte.
    handle, temporary = tempfile.mkstemp(dir=root, suffix=".incoming")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _item_out(row: dict[str, Any]) -> CompanyItemOut:
    return CompanyItemOut(
        id=str(row["id"]),
        kind=str(row["kind"]),
        categoryId=str(row["category_id"]),
        title=str(row["title"]),
        link=str(row["link"]),
        subtitle=row["subtitle"],
        description=row["description"],
        image=row["image"],
        imageSha256=row["image_sha256"],
        author=row["author"],
        year=row["year"],
        publishedAt=row["published_on"],
        price=row["price"],
        seats=row["seats"],
        takenSeats=row["taken_seats"],
        startsAt=row["starts_at"],
        endsAt=row["ends_at"],
        places=list(row["places"]),
        order=int(row["position"] or 0),
        enabled=bool(row["enabled"]),
    )


def _refuse(code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=code, detail=detail)


def _publish_refused(outcome: str) -> HTTPException:
    """Il rifiuto di una voce come risposta: la pastiglia che manca e' un
    errore di chi scrive (422), il resto un conflitto (409)."""
    if outcome == "no_category":
        return _refuse(status.HTTP_422_UNPROCESSABLE_CONTENT, outcome)
    return _refuse(status.HTTP_409_CONFLICT, outcome)


def register(
    app: FastAPI,
    *,
    database: Store,
    settings: Settings,
    clock: Callable[[], datetime],
    authenticated: Any,
) -> None:
    """Le rotte di `/company/showcase`, dentro `create_app`."""

    def company_of(caller: User) -> str:
        """Il tag dell'azienda di [caller], riletto ora dal registro (S1)."""
        tag = company_tag_for_email(caller.email, database)
        if tag is None or not may_publish(tag, caller.email, database):
            raise _refuse(status.HTTP_403_FORBIDDEN, "not_a_company")
        return tag

    def allowed(tag: str, kind: str) -> None:
        if kind not in database.company_kinds(tag):
            raise _refuse(status.HTTP_403_FORBIDDEN, "kind_not_allowed")

    @app.get("/company/showcase", response_model=CompanyShowcaseOut)
    def company_showcase(caller: User = authenticated) -> CompanyShowcaseOut:
        tag = company_of(caller)
        categories, items = database.company_showcase(tag)
        return CompanyShowcaseOut(
            tag=tag,
            name=database.company_name(tag) or "",
            kinds=sorted(database.company_kinds(tag)),
            categories=[
                CompanyCategoryOut(
                    id=str(row["id"]),
                    kind=str(row["kind"]),
                    label=str(row["label"]),
                    enabled=bool(row["enabled"]),
                    order=int(row["position"] or 0),
                )
                for row in categories
            ],
            items=[_item_out(row) for row in items],
        )

    @app.put("/company/showcase/categories/{category_id}", status_code=204)
    def company_publish_category(
        category_id: str, body: CompanyCategoryIn, caller: User = authenticated
    ) -> Response:
        try:
            _id(category_id)
        except ValueError:
            raise _refuse(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_id") from None
        tag = company_of(caller)
        allowed(tag, body.kind)
        record = {"id": category_id, **body.model_dump()}
        outcome = database.company_publish_category(tag, record, by=None, now=clock())
        if outcome != "ok":
            # `taken` o `withdrawn` (D832c): l'Admin conserva il ritiro.
            raise _refuse(status.HTTP_409_CONFLICT, outcome)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.delete("/company/showcase/categories/{category_id}", status_code=204)
    def company_withdraw_category(category_id: str, caller: User = authenticated) -> Response:
        tag = company_of(caller)
        # **404 anche per quella di un altro**: 403 direbbe che esiste.
        if not database.company_withdraw_category(tag, category_id):
            raise _refuse(status.HTTP_404_NOT_FOUND, "unknown_category")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.put("/company/showcase/items/{item_id}", status_code=204)
    def company_publish_item(
        item_id: str, body: CompanyItemIn, caller: User = authenticated
    ) -> Response:
        try:
            _id(item_id)
        except ValueError:
            raise _refuse(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_id") from None
        tag = company_of(caller)
        allowed(tag, body.kind)

        record = body.model_dump(exclude={"image_data", "remove_image"})
        record["id"] = item_id
        previous = database.showcase_item(item_id)
        if previous is not None and previous["company_tag"] == tag:
            record["image"] = previous["image"]
            record["image_sha256"] = previous["image_sha256"]
        if body.remove_image:
            record["image"] = record["image_sha256"] = None
        data: bytes | None = None
        if body.image_data is not None:
            try:
                data = b64decode(body.image_data, validate=True)
            except (BinasciiError, ValueError):
                raise _refuse(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_image") from None
            if not data or len(data) > MAX_IMAGE_BYTES:
                raise _refuse(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_image")
            try:
                data = reencode(data)
            except BadImage:
                raise _refuse(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_image") from None
            record["image"], record["image_sha256"] = image_name_of(data)
            if not settings.showcase_images_path:
                # Nessuna cartella dichiarata: **si dice**, invece di pubblicare
                # una voce che nomina un file che nessuno servira'.
                raise _refuse(status.HTTP_503_SERVICE_UNAVAILABLE, "no_image_store")

        # **Prima la voce, poi i byte?** No: prima i byte. Una voce che nomina
        # un file assente lascerebbe il glifo; un file senza voce non lo vede
        # nessuno, e la prossima pubblicazione con la stessa impronta lo riusa.
        # **Ma solo per una voce che passera'**: il rifiuto si chiede prima, o
        # ogni richiesta rifiutata lascerebbe un file sul disco.
        if data is not None:
            refusal = database.company_item_refusal(tag, record)
            if refusal is not None:
                raise _publish_refused(refusal)
            _write_image(settings.showcase_images_path, str(record["image"]), data)

        outcome = database.company_publish_item(tag, record, by=None, now=clock())
        if outcome != "ok":
            raise _publish_refused(outcome)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.delete("/company/showcase/items/{item_id}", status_code=204)
    def company_withdraw_item(item_id: str, caller: User = authenticated) -> Response:
        tag = company_of(caller)
        if not database.company_withdraw_item(tag, item_id):
            raise _refuse(status.HTTP_404_NOT_FOUND, "unknown_item")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

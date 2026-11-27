"""Repository git veri e temporanei per le prove di Genesi (D918).

Un modulo semplice, non un conftest: i test lo importano (`from c2c_repos import repos`).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from four_monkeys_api.c2c_import import Converted

IDENT = ["-c", "user.email=t@t", "-c", "user.name=t"]


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout


def write_package(path: Path, package: dict) -> None:
    """Scrive come i file veri: LF, indent 2, newline finale."""
    with open(path, "w", encoding="utf-8", newline="\n") as out:
        json.dump(package, out, ensure_ascii=False, indent=2)
        out.write("\n")


@pytest.fixture
def repos(tmp_path: Path) -> tuple[Path, Path]:
    origin = tmp_path / "origin.git"
    git(tmp_path, "init", "--bare", "-b", "main", str(origin))
    seed = tmp_path / "seed"
    git(tmp_path, "-c", "core.autocrlf=false", "clone", str(origin), str(seed))
    (seed / "itinerari").mkdir()
    package = {
        "formato": "4monkeys-itinerari",
        "versione": 1,
        "esportato": "2026-09-29T00:00:00Z",
        "luoghi": [
            {
                "nome": "Torre Castello",
                "paese": "IT",
                "pareti": [
                    {
                        "nome": "Torre Castello",
                        "disciplina": "climbing",
                        "esposizione": "w",
                        "itinerari": [
                            {
                                "id": "IT-21:routes:routes-climbing:0007",
                                "nome": "Vecchia",
                                "links": [
                                    {
                                        "provider": "camptocamp",
                                        "url": "https://www.camptocamp.org/routes/9",
                                        "siteName": None,
                                    }
                                ],
                            }
                        ],
                        "lat": None,
                        "lon": None,
                    }
                ],
                "lat": None,
                "lon": None,
            }
        ],
    }
    write_package(seed / "itinerari" / "IT-21-piemonte-climbing.json", package)
    git(seed, *IDENT, "add", "-A")
    git(seed, *IDENT, "commit", "-m", "seed")
    git(seed, "push", "origin", "main")
    work = tmp_path / "work"
    git(tmp_path, "-c", "core.autocrlf=false", "clone", str(origin), str(work))
    git(work, "config", "user.email", "console@4monkeys.app")
    git(work, "config", "user.name", "4Monkeys console")
    return origin, work


def via(nome: str, cid: str) -> tuple[str, Converted]:
    return cid, Converted(
        place="Torre Castello",
        wall="Torre Castello",
        aspect="W",
        route={
            "nome": nome,
            "links": [
                {
                    "provider": "camptocamp",
                    "url": f"https://www.camptocamp.org/routes/{cid}",
                    "siteName": None,
                }
            ],
        },
    )

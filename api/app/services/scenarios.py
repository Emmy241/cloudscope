"""Built-in synthetic scenarios (PLAN §1.9). They are validated exactly like uploads, every
time they are loaded: shipping them with the image does not make them trusted."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.collector.fixture.bundle import Bundle, validate_bytes

SCENARIO_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "scenarios"


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    description: str
    account_id: str
    regions: tuple[str, ...]
    sha256: str


def _read(key: str) -> bytes:
    if key not in _keys():
        raise KeyError(key)
    return (SCENARIO_DIR / key / "bundle.json").read_bytes()


@lru_cache(maxsize=1)
def _keys() -> frozenset[str]:
    if not SCENARIO_DIR.is_dir():
        return frozenset()
    return frozenset(p.name for p in SCENARIO_DIR.iterdir() if (p / "bundle.json").is_file())


def load(key: str) -> Bundle:
    """Raises KeyError for an unknown scenario, BundleError if the file is not acceptable."""
    return validate_bytes(_read(key))


def catalogue() -> list[Scenario]:
    out = []
    for key in sorted(_keys()):
        raw = _read(key)
        bundle = validate_bytes(raw)
        out.append(
            Scenario(
                key=key,
                title=bundle.title,
                description=bundle.description,
                account_id=bundle.account_id,
                regions=bundle.regions,
                sha256=hashlib.sha256(raw).hexdigest(),
            )
        )
    return out

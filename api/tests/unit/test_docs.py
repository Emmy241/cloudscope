"""Documentation honesty: every test the acceptance evidence cites must exist, and every
screenshot the case study shows must be in the repository."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).parents[3]
TESTS = ROOT / "api" / "tests"


def _defined_tests() -> set[str]:
    names: set[str] = set()
    for path in TESTS.rglob("test_*.py"):
        names |= set(re.findall(r"^def (test_\w+)", path.read_text(encoding="utf-8"), re.M))
    return names


def test_acceptance_evidence_cites_only_real_tests() -> None:
    for doc in ("docs/acceptance.md", "PLAN.md"):
        text = (ROOT / doc).read_text(encoding="utf-8")
        cited = set(re.findall(r"\b(test_[a-z0-9_]+)\b(?!\.py)", text))
        cited -= {"test_attack_paths_golden", "test_compare"}  # module names in prose
        missing = sorted(cited - _defined_tests())
        assert missing == [], f"{doc} cites tests that do not exist: {missing}"


def test_cited_test_files_exist() -> None:
    text = (ROOT / "docs" / "acceptance.md").read_text(encoding="utf-8")
    for path in set(re.findall(r"`((?:api|web)/[\w/.-]+\.(?:py|ts|tsx|json))", text)):
        if "*" not in path:
            assert (ROOT / path).exists(), path


def test_case_study_screenshots_exist() -> None:
    text = (ROOT / "docs" / "case-study.md").read_text(encoding="utf-8")
    shots = re.findall(r"\]\((screenshots/[\w-]+\.png)\)", text)
    assert len(shots) >= 4
    for shot in shots:
        assert (ROOT / "docs" / shot).exists(), shot

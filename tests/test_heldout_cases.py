"""scripts/heldout_cases.py: the filters and the case files of the held-out set."""

from __future__ import annotations

import importlib.util
import sys
import tomllib
from pathlib import Path

from alien_hunt.cli import _load_known

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "heldout_cases.py"
_spec = importlib.util.spec_from_file_location("heldout_cases", SCRIPT)
hc = importlib.util.module_from_spec(_spec)
sys.modules["heldout_cases"] = hc
_spec.loader.exec_module(hc)


def case(ident: str, repo: str, family: str) -> dict:
    return {"id": ident, "repo": repo, "family": family}


def test_symbols_come_from_targets_and_leave_out_dunders():
    targets = ["src/pkg/sub/mod.py:Parser.__init__:10-20", "src/pkg/__init__.py:load:1-4", "lib.py:Outer.inner:5-9"]
    assert hc.symbols_from_targets(targets) == ["Parser", "pkg.sub.mod", "load", "pkg", "Outer", "inner", "lib"]


def test_pick_limits_a_family_and_a_repository_and_is_seeded():
    pool = [case(f"G{n}", f"o/r{n // 2}", "a" if n < 8 else "b") for n in range(12)]
    first = hc.pick_cases(pool, seed=3, count=10, per_family=3)
    assert first == hc.pick_cases(list(reversed(pool)), seed=3, count=10, per_family=3)
    assert sum(item["family"] == "a" for item in first) <= 3 and sum(item["family"] == "b" for item in first) <= 3
    assert len({item["repo"] for item in first}) == len(first)
    assert hc.pick_cases(pool, seed=4, count=10, per_family=3) != first or len(first) < 10


def test_case_file_loads_as_known_advisories(tmp_path: Path):
    selected = {
        "id": "GHSA-aaaa-bbbb-cccc", "repo": "o/r", "family": "resource-exhaustion", "published": "2026-09-01T00:00:00Z",
        "before": "a" * 40, "after": "b" * 40, "targets": ["src/pkg/mod.py:fn:1-3"],
    }
    path = tmp_path / "case.toml"
    path.write_text(hc.render_toml(selected, "CVE-2026-1", budget=4, cutoff="June 2026"), encoding="utf-8")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert data["url"] == "https://github.com/o/r" and data["commit"] == "a" * 40 and data["fix"] == "b" * 40
    (known,) = _load_known(path)
    assert known.id == "GHSA-aaaa-bbbb-cccc" and known.cve == "CVE-2026-1"
    assert known.class_label == "denial of service" and known.symbols == ["fn", "pkg.mod"]


def test_ids_in_earlier_case_files_are_found(tmp_path: Path):
    (tmp_path / "one.toml").write_text('[[known]]\nid = "GHSA-1111-2222-3333"\n\n[[known]]\nid = "GHSA-4444-5555-6666"\n', encoding="utf-8")
    assert hc.known_ids(tmp_path) == {"GHSA-1111-2222-3333", "GHSA-4444-5555-6666"}
    assert "GHSA-ffqj-6fqr-9h24" in hc.known_ids(Path(__file__).resolve().parents[1] / "cases")

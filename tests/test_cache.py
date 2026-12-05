"""The stage cache: paid, seed-independent stages are paid once; hunts never come from it."""

import json
import shutil
from pathlib import Path

import pytest

from alien_hunt.budget import Budget
from alien_hunt.cache import StageCache
from alien_hunt.cli import build_parser
from alien_hunt.config import Prices
from alien_hunt.pipeline import execute
from test_pipeline import FIXTURE, ScriptedModel


class OnceModel(ScriptedModel):
    """Fails when a plain review or the invariant filter is asked the same thing twice, in this run or across runs."""

    seen: set[str] = set()

    def chat(self, *, messages, tools, max_tokens):
        blob = "\n".join(message.get("content") or "" for message in messages)
        if "STAGE: plain" in blob or "STAGE: invariants" in blob:
            assert blob not in OnceModel.seen, "the same review was paid for twice"
            OnceModel.seen.add(blob)
        return super().chat(messages=messages, tools=tools, max_tokens=max_tokens)


def count(model: ScriptedModel, stage: str) -> int:
    return sum(1 for prompt in model.prompts if f"STAGE: {stage}" in prompt)


def candidates_rated(model: ScriptedModel) -> int:
    return sum(prompt.count("Candidate c") for prompt in model.prompts if "STAGE: coherence" in prompt)


def run(model, out: Path, cache: Path | None, *, seed: int, checkout: Path = FIXTURE, run_id: str = "r", **extra):
    return execute(
        checkout,
        model=model,
        budget=Budget(limit_usd=5),
        prices=Prices(1, 1, 1),
        out_dir=out,
        sample_limit=1000,
        confirm_mode="local",
        scanners=False,
        target="fixture",
        commit="c" * 40,
        run_id=run_id,
        seed=seed,
        cache_dir=cache,
        **extra,
    )


def test_second_seed_pays_only_for_new_candidates_and_hunts(tmp_path: Path):
    OnceModel.seen = set()
    cache = tmp_path / "cache"
    first, second = OnceModel(), OnceModel()
    run(first, tmp_path / "a", cache, seed=0, run_id="run-a")
    run(second, tmp_path / "b", cache, seed=1, run_id="run-b")
    assert count(first, "plain") == 3 and count(second, "plain") == 0
    assert count(first, "invariants") == 1 and count(second, "invariants") == 0
    assert 0 < candidates_rated(second) < candidates_rated(first)        # only the candidates the first seed never drew
    assert count(second, "hunt") > 0                                     # hunts are never read from the cache
    spent = {entry["stage"] for entry in json.loads((tmp_path / "b" / "usage.json").read_text())["entries"]}
    assert "plain" not in spent and "atoms" not in spent


def test_report_and_run_record_name_cached_stages(tmp_path: Path):
    cache = tmp_path / "cache"
    run(ScriptedModel(), tmp_path / "a", cache, seed=0, run_id="run-a")
    run(ScriptedModel(), tmp_path / "b", cache, seed=1, run_id="run-b")
    report = (tmp_path / "b" / "REPORT.md").read_text(encoding="utf-8")
    assert "## Cache" in report
    row = next(line for line in report.splitlines() if line.startswith("| plain-review"))
    assert "| 3 | 0 |" in row and "run-a" in row
    assert not any(line.startswith("| hunt") for line in report.splitlines())
    rows = {item["stage"]: item for item in json.loads((tmp_path / "b" / "run.json").read_text())["cache"]}
    assert rows["plain-review"]["from_runs"] == ["run-a"] and rows["plain-review"]["hits"] == 3
    assert rows["plain-review"]["usd_not_spent"] > 0
    first = {item["stage"]: item for item in json.loads((tmp_path / "a" / "run.json").read_text())["cache"]}
    assert first["plain-review"]["hits"] == 0 and first["plain-review"]["misses"] == 3


class WarmModel(ScriptedModel):
    def chat(self, *, messages, tools, max_tokens, temperature=None):
        return super().chat(messages=messages, tools=tools, max_tokens=max_tokens)


def test_a_prompt_relevant_config_field_changes_the_key(tmp_path: Path):
    cache = tmp_path / "cache"
    run(WarmModel(), tmp_path / "a", cache, seed=0)
    for index, change in enumerate(({"review_rounds": 7}, {"coherence_batch": 5}, {"max_output": 3000}, {"plain_temperature": 0.5})):
        model = WarmModel()
        run(model, tmp_path / f"c{index}", cache, seed=0, **change)
        assert count(model, "plain") == 3, change


def test_another_tree_or_commit_is_another_key(tmp_path: Path):
    cache = tmp_path / "cache"
    run(ScriptedModel(), tmp_path / "a", cache, seed=0)
    edited = tmp_path / "samplelib"
    shutil.copytree(FIXTURE, edited)
    (edited / "samplelib" / "__init__.py").write_text(
        (edited / "samplelib" / "__init__.py").read_text() + "\n# an edit\n", encoding="utf-8"
    )
    model = ScriptedModel()
    run(model, tmp_path / "b", cache, seed=0, checkout=edited)
    assert count(model, "plain") == 3
    same = ScriptedModel()
    run(same, tmp_path / "c", cache, seed=0)
    assert count(same, "plain") == 0


def test_key_changes_with_the_fingerprint():
    one = StageCache(Path("x"), {"chat_model": "a", "seed_free": 1}, "r")
    two = StageCache(Path("x"), {"chat_model": "b", "seed_free": 1}, "r")
    assert one.key("plain-review", 0) != two.key("plain-review", 0)
    assert one.key("plain-review", 0) != one.key("plain-review", 1)
    assert one.key("plain-review", 0) == StageCache(Path("y"), {"chat_model": "a", "seed_free": 1}, "other").key("plain-review", 0)


def test_off_by_default_and_not_written(tmp_path: Path):
    model = ScriptedModel()
    run(model, tmp_path / "a", None, seed=0)
    run(model, tmp_path / "b", None, seed=0)
    assert count(model, "plain") == 6
    report = (tmp_path / "b" / "REPORT.md").read_text(encoding="utf-8")
    assert "## Cache" not in report
    assert "cache" not in json.loads((tmp_path / "b" / "run.json").read_text())
    assert not (tmp_path / "cache").exists()


def test_a_failed_rating_is_not_stored(tmp_path: Path):
    class NoRatings(ScriptedModel):
        def chat(self, *, messages, tools, max_tokens):
            blob = "\n".join(message.get("content") or "" for message in messages)
            if "STAGE: coherence" in blob:
                self.prompts.append(blob)
                from alien_hunt.types import ChatResponse

                return ChatResponse("not json", [], 100, 50)
            return super().chat(messages=messages, tools=tools, max_tokens=max_tokens)

    cache = tmp_path / "cache"
    run(NoRatings(), tmp_path / "a", cache, seed=0)
    rows = {item["stage"]: item for item in json.loads((tmp_path / "a" / "run.json").read_text())["cache"]}
    assert "coherence" not in rows
    again = ScriptedModel()
    run(again, tmp_path / "b", cache, seed=0)
    assert candidates_rated(again) > 0


def test_cli_flags():
    parser = build_parser()
    args = parser.parse_args(["run", "--local", "x"])
    assert args.cache is None and args.no_cache is False
    args = parser.parse_args(["run", "--local", "x", "--cache", "cache", "--no-cache"])
    assert args.cache == Path("cache") and args.no_cache is True

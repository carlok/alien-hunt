"""A content-addressed cache for the paid stages that do not depend on `--seed`: the plain reviews, the embeddings of
their claims, the invariant filter and the coherence ratings. Hunts are never cached: each one is what is measured."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def tree_digest(root: Path) -> str:
    """A hash of every file under a checkout (names and bytes, `.git` left out), so a key never rests on a commit
    string alone: a `--local` tree with no commit still gets one."""

    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if ".git" in relative.parts or "__pycache__" in relative.parts or not path.is_file() or path.is_symlink():
            continue
        digest.update(relative.as_posix().encode("utf-8") + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def digest(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode("utf-8")).hexdigest()


@dataclass
class CacheEvent:
    stage: str
    hit: bool
    usd: float                       # a hit: what the entry cost when it was paid for. A miss: what this run paid
    from_run: str | None = None


@dataclass
class StageCache:
    """`fingerprint` holds everything that makes two runs interchangeable for these stages: the repository, the full
    commit and a digest of the tree, both models, every config field that changes a prompt or a reply, the alien-hunt
    version, and a digest of the prompt code. The seed is not in it."""

    root: Path
    fingerprint: dict
    run_id: str
    events: list[CacheEvent] = field(default_factory=list)

    def key(self, stage: str, *parts: object) -> str:
        return digest(self.fingerprint, stage, *parts)

    def _path(self, key: str) -> Path:
        return self.root / key[:2] / f"{key}.json"

    def get(self, stage: str, key: str) -> dict | None:
        try:
            entry = json.loads(self._path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(entry, dict) or "value" not in entry:
            return None
        self.events.append(CacheEvent(stage, True, float(entry.get("usd") or 0.0), entry.get("run_id")))
        return entry

    def put(self, stage: str, key: str, value: object, usd: float) -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "stage": stage,
            "value": value,
            "usd": usd,
            "run_id": self.run_id,
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        scratch = path.with_suffix(f".{os.getpid()}.tmp")
        scratch.write_text(json.dumps(entry, sort_keys=True), encoding="utf-8")
        scratch.replace(path)                       # whole entry or none: a killed run never leaves half of one
        self.events.append(CacheEvent(stage, False, usd))

    def summary(self) -> list[dict]:
        """One row per stage: how many items came from the cache, how many were paid for, and from which runs."""

        rows: dict[str, dict] = {}
        for event in self.events:
            row = rows.setdefault(
                event.stage, {"stage": event.stage, "hits": 0, "misses": 0, "usd_not_spent": 0.0, "usd_paid": 0.0, "from_runs": []}
            )
            if event.hit:
                row["hits"] += 1
                row["usd_not_spent"] += event.usd
                if event.from_run and event.from_run not in row["from_runs"]:
                    row["from_runs"].append(event.from_run)
            else:
                row["misses"] += 1
                row["usd_paid"] += event.usd
        return list(rows.values())


def render_section(rows: list[dict]) -> str:
    """The REPORT.md section: which stages were read from the cache, and from which earlier run."""

    lines = ["## Cache", ""]
    if not rows:
        return "\n".join(lines + ["Nothing was looked up.", ""])
    lines += [
        "A hit costs 0 USD in this run. USD not spent is what the entry cost when an earlier run paid for it.",
        "",
        "| Stage | From the cache | Paid here | USD not spent | USD paid here | Earlier runs |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        earlier = ", ".join(row["from_runs"]) or "-"
        lines.append(
            f"| {row['stage']} | {row['hits']} | {row['misses']} | {row['usd_not_spent']:.4f} | {row['usd_paid']:.4f} | {earlier} |"
        )
    return "\n".join(lines) + "\n"

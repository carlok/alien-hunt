#!/usr/bin/env python3
"""From snapshotted advisory cases to the held-out set of the pre-registered test.

    wheels CASES --out wheels.json    can a reproducer be confirmed on this library with no network and no compiler?
    pick   --ceiling C.json --wheels W.json --pool P.json --out selection.json
                                      the cases that pass every filter, then a seeded draw with the family limit
    toml   SELECTION --db ADVISORIES --out DIR
                                      one `--known` file per selected case

`wheels` needs the network (PyPI's JSON, no download) and reads the first fix commit's date from `bench_cases`'s GitHub
cache. A confirmation mounts the checkout as it is, so a library that needs a build step is out: the release nearest the
commit must have a pure-Python wheel, and every declared dependency must have a wheel for the container's CPython and
architecture uploaded on or before the commit. Nothing from a target is run. `toml` reads structured advisory fields and
the functions the fix changed; the advisory's prose is never read.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

FAMILY_CLASS: dict[str, tuple[str, list[str]]] = {
    "resource-exhaustion": ("denial of service", ["dos", "resource exhaustion", "unbounded allocation", "algorithmic complexity", "memory exhaustion", "cpu exhaustion"]),
    "authn-authz": ("authentication or authorization bypass", ["auth bypass", "access control", "missing authorization", "improper authentication", "privilege escalation"]),
    "path-and-file": ("path traversal", ["directory traversal", "arbitrary file access", "symlink", "file write", "zip slip"]),
    "injection": ("injection", ["command injection", "code injection", "sql injection", "xss", "template injection", "cross-site scripting"]),
    "info-disclosure": ("information disclosure", ["sensitive data exposure", "secret leak", "information leak"]),
    "ssrf-redirect-xxe": ("server-side request forgery", ["ssrf", "open redirect", "xxe", "request forgery", "xml external entity"]),
    "memory-and-numeric": ("memory safety or numeric error", ["integer overflow", "buffer overflow", "out-of-bounds", "numeric error"]),
    "crypto-and-tls": ("cryptographic weakness", ["certificate validation", "tls", "weak crypto", "signature verification", "key confusion"]),
    "deserialization": ("unsafe deserialization", ["deserialisation", "pickle", "code execution"]),
    "crash-and-errors": ("crash", ["unhandled exception", "error handling", "denial of service"]),
    "input-validation": ("improper input validation", ["input validation", "validation", "sanitization"]),
    "other": ("other", []),
}


def cache_name(endpoint: str) -> str:
    """The file name `bench_cases.GhApi` gives an endpoint's cached answer."""

    return re.sub(r"[^A-Za-z0-9_.-]+", "_", endpoint) + ".json"


def first_fix_time(case: dict, gh_cache: Path) -> datetime | None:
    sha = case["commits"][0]
    path = gh_cache / cache_name(f"repos/{case['repo']}/commits/{sha}")
    if not path.is_file():                       # the advisory's URL may have used a short sha
        stem = cache_name(f"repos/{case['repo']}/commits/")[: -len(".json")]
        path = next(iter(sorted(gh_cache.glob(f"{stem}{sha[:7]}*.json"))), path)
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
        text = info["commit"]["committer"]["date"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def check_wheels(case: dict, commit_time: datetime, *, python_tag: str = "cp312") -> dict:
    """Whether the library is pure Python and its dependencies have wheels. Uses alien-hunt's own resolver."""

    from alien_hunt.confirm import (
        _marker_applies,
        fetch_pypi_files,
        fetch_pypi_requires,
        parse_requirement,
        parse_upload_time,
        resolve_wheels,
    )

    name = case["package"]
    out: dict = {"package": name, "ok": False}
    try:
        files = fetch_pypi_files(name)
    except Exception as exc:
        return {**out, "why": f"PyPI: {type(exc).__name__}"}
    dated = [(parse_upload_time(f.get("upload_time_iso_8601") or f.get("upload_time")), f) for f in files]
    before = [(when, f) for when, f in dated if when and when <= commit_time]
    if not before:
        return {**out, "why": "no release on or before the commit"}
    version = max(before, key=lambda pair: pair[0])[1]["version"]
    out["release"] = version
    pure = any(
        f.get("version") == version and str(f.get("filename", "")).endswith("py3-none-any.whl") for _, f in dated
    )
    if not pure:
        return {**out, "why": "no pure-Python wheel for the release nearest the commit"}
    try:
        requires = fetch_pypi_requires(name, version)
    except Exception as exc:
        return {**out, "why": f"PyPI requires: {type(exc).__name__}"}
    wanted = []
    for entry in requires:
        spec, _, marker = str(entry).partition(";")
        if marker and not _marker_applies(marker):
            continue
        parsed = parse_requirement(spec)
        if parsed:
            wanted.append(parsed)
    chosen, missing = resolve_wheels(wanted, commit_time, python_tag=python_tag)
    out.update({"dependencies": [item["name"] for item in chosen], "missing": missing})
    out["ok"] = not missing
    if missing:
        out["why"] = "no wheel for " + ", ".join(missing[:5])
    return out


def cmd_wheels(args) -> int:
    results = {}
    for folder in sorted(args.cases.glob("GHSA-*")):
        case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
        when = first_fix_time(case, args.gh_cache)
        results[case["id"]] = (
            {"package": case["package"], "ok": False, "why": "no commit date in the GitHub cache"}
            if when is None
            else check_wheels(case, when, python_tag=args.python_tag)
        )
        print(case["id"], results[case["id"]].get("ok"), results[case["id"]].get("why", ""), file=sys.stderr)
    args.out.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


def pick_cases(
    cases: list[dict], *, seed: int, count: int, per_family: int
) -> list[dict]:
    """A seeded shuffle, taking cases while a family has fewer than `per_family` and a repository none yet."""

    pool = sorted(cases, key=lambda item: item["id"])
    random.Random(seed).shuffle(pool)
    taken: list[dict] = []
    families: dict[str, int] = {}
    repos: set[str] = set()
    for item in pool:
        if len(taken) >= count:
            break
        if families.get(item["family"], 0) >= per_family or item["repo"].lower() in repos:
            continue
        taken.append(item)
        families[item["family"]] = families.get(item["family"], 0) + 1
        repos.add(item["repo"].lower())
    return taken


def known_ids(folder: Path) -> set[str]:
    """Advisory ids in the case files of earlier runs (`cases/*.toml`): the tool has already been run, and tuned, on them."""

    return {
        match
        for path in Path(folder).glob("*.toml")
        for match in re.findall(r'^id\s*=\s*"(GHSA-[^"]+)"', path.read_text(encoding="utf-8"), re.M)
    }


def library_lines(folder: Path) -> int:
    return sum(len(path.read_text(encoding="utf-8", errors="ignore").splitlines()) for path in folder.rglob("*.py"))


def cmd_pick(args) -> int:
    if args.fixed_after and not args.gh_cache:
        raise SystemExit("--fixed-after needs --gh-cache")
    ceiling = {item["id"]: item for item in json.loads(args.ceiling.read_text(encoding="utf-8"))["cases"]}
    wheels = json.loads(args.wheels.read_text(encoding="utf-8"))
    pool = json.loads(args.pool.read_text(encoding="utf-8")) if args.pool else {}
    manifest = {
        json.loads(line)["id"]: json.loads(line)
        for line in args.manifest.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    steps = [("snapshotted", len(ceiling))]
    seen = known_ids(args.exclude_known) if args.exclude_known else set()
    alive = {i: r for i, r in ceiling.items() if i not in seen}
    steps.append((f"not already in a case file of this repository ({len(seen)} ids)", len(alive)))
    alive = {i: r for i, r in alive.items() if r.get("status") == "ok" and r.get("targets")}
    steps.append(("fix changes a function in the vulnerable tree", len(alive)))
    if args.max_targets:
        alive = {i: r for i, r in alive.items() if len(r["targets"]) <= args.max_targets}
        steps.append((f"the fix changes at most {args.max_targets} functions", len(alive)))
    alive = {i: r for i, r in alive.items() if (r.get("drawn_hit") or 0) > 0}
    steps.append(("drawn_hit above 0 over the seeds", len(alive)))
    if args.fixed_after:
        def late(ident: str) -> bool:
            when = first_fix_time(manifest[ident], args.gh_cache)
            return when is not None and when.date().isoformat() > args.fixed_after

        alive = {i: r for i, r in alive.items() if late(i)}
        steps.append((f"first fix commit after {args.fixed_after}", len(alive)))
    alive = {i: r for i, r in alive.items() if wheels.get(i, {}).get("ok")}
    steps.append(("pure-Python wheel and every dependency has a wheel", len(alive)))
    if pool:
        alive = {i: r for i, r in alive.items() if pool.get(i, {}).get("pairs", 0) > 0 and not pool.get(i, {}).get("error")}
        steps.append(("`alien-hunt pool` runs and yields pairs", len(alive)))
    candidates = [
        {**manifest[i], "drawn_hit": r["drawn_hit"], "targets": r["targets"], "pool_size": r["pool_size"],
         "library_lines": library_lines(args.cases / i / "before") if args.cases else None}
        for i, r in alive.items()
    ]
    chosen = pick_cases(candidates, seed=args.seed, count=args.count, per_family=args.per_family)
    steps.append((f"drawn: seed {args.seed}, at most {args.per_family} per family, one per repository", len(chosen)))
    args.out.write_text(
        json.dumps({"steps": steps, "cases": sorted(chosen, key=lambda item: item["id"])}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    for label, number in steps:
        print(f"{number:4d}  {label}")
    return 0


def symbols_from_targets(targets: list[str]) -> list[str]:
    """Function names and dotted module paths from `file:function:lines` targets, with no duplicates. A dunder such as
    `__init__` would match any claim that mentions one, so it is left out."""

    out: list[str] = []
    for target in targets:
        path, _, rest = target.partition(":")
        function = rest.rsplit(":", 1)[0]
        module = re.sub(r"\.py$", "", re.sub(r"^src/", "", path)).replace("/", ".")
        module = re.sub(r"\.__init__$", "", module)
        names = [part for part in function.split(".") if part and part != "<module>" and not re.fullmatch(r"__\w+__", part)]
        for symbol in [*names, module]:
            if symbol and symbol not in out:
                out.append(symbol)
    return out


def advisory_cve(db: Path, ident: str) -> str | None:
    for path in db.rglob(f"{ident}.json"):
        for alias in json.loads(path.read_text(encoding="utf-8")).get("aliases") or []:
            if str(alias).startswith("CVE-"):
                return str(alias)
    return None


def render_toml(case: dict, cve: str | None, *, budget: float, cutoff: str) -> str:
    label, others = FAMILY_CLASS.get(case["family"], FAMILY_CLASS["other"])
    quote = json.dumps
    lines = [
        f"# {case['repo']} at the parent of the earliest fix. Advisory published {case['published'][:10]}, after the model's",
        f"# training cut-off ({cutoff}). The class, its other names and the symbols come from the advisory's CWE ids and from",
        "# the functions the fix commit changed; the advisory's text was not read. `fix` is the commit to replay against.",
        f"url = {quote('https://github.com/' + case['repo'])}",
        f"commit = {quote(case['before'])}",
        f"fix = {quote(case['after'])}",
        f"budget = {budget:g}",
        "",
        "[[known]]",
        f"id = {quote(case['id'])}",
    ]
    if cve:
        lines.append(f"cve = {quote(cve)}")
    lines += [
        f"class = {quote(label)}",
        f"classes = {quote(others)}",
        f"symbols = {quote(symbols_from_targets(case['targets']))}",
        "",
    ]
    return "\n".join(lines)


def cmd_toml(args) -> int:
    selection = json.loads(args.selection.read_text(encoding="utf-8"))
    args.out.mkdir(parents=True, exist_ok=True)
    for case in selection["cases"]:
        text = render_toml(case, advisory_cve(args.db, case["id"]), budget=args.budget, cutoff=args.cutoff)
        (args.out / f"{case['id']}.toml").write_text(text, encoding="utf-8")
        print(args.out / f"{case['id']}.toml")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="heldout_cases", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    wheels = sub.add_parser("wheels")
    wheels.add_argument("cases", type=Path)
    wheels.add_argument("--out", type=Path, required=True)
    wheels.add_argument("--gh-cache", type=Path, required=True)
    wheels.add_argument("--python-tag", default="cp312")
    pick = sub.add_parser("pick")
    pick.add_argument("--manifest", type=Path, required=True)
    pick.add_argument("--ceiling", type=Path, required=True)
    pick.add_argument("--wheels", type=Path, required=True)
    pick.add_argument("--pool", type=Path, help="JSON from id to {pairs, error}")
    pick.add_argument("--cases", type=Path, help="the snapshots, to record each one's lines of library Python")
    pick.add_argument("--exclude-known", type=Path, help="a folder of case files (cases/): their advisory ids are left out")
    pick.add_argument("--fixed-after", help="also require the first fix commit to be dated after this day (YYYY-MM-DD)")
    pick.add_argument("--gh-cache", type=Path, help="bench_cases's GitHub cache, for the fix commit dates")
    pick.add_argument("--max-targets", type=int, default=0, help="leave out a case whose fix changes more functions than this")
    pick.add_argument("--out", type=Path, required=True)
    pick.add_argument("--seed", type=int, default=0)
    pick.add_argument("--count", type=int, default=12)
    pick.add_argument("--per-family", type=int, default=3)
    toml = sub.add_parser("toml")
    toml.add_argument("selection", type=Path)
    toml.add_argument("--db", type=Path, required=True)
    toml.add_argument("--out", type=Path, required=True)
    toml.add_argument("--budget", type=float, default=4)
    toml.add_argument("--cutoff", default="June 2026")
    args = parser.parse_args(argv)
    return {"wheels": cmd_wheels, "pick": cmd_pick, "toml": cmd_toml}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())

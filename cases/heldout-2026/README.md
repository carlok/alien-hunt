# Held-out cases, 2026

Twelve advisory cases for the pre-registered test in `reports/heldout-arms/`. Each file has the repository, the vulnerable commit (the parent of the earliest fix), the fix commit (`fix`, the commit `replay --against` takes), a budget, and one `[[known]]` entry. The class, its other names and the symbols come from the advisory's CWE ids and from the functions the fix changed. No advisory text was read.

## The model's cut-off, `T`

`T = 2026-06-30`. Anthropic's model overview (https://platform.claude.com/docs/en/models/overview, read 2026-12-05) lists Claude Sonnet 5.5 (`claude-sonnet-5-5`) with a training data cut-off and a reliable knowledge cut-off of June 2026. It gives the month only, so `T` is the last day of that month.

## How the cases were chosen

Built with `scripts/bench_cases.py select` and `snapshot`, `scripts/pool_ceiling.py measure` and `scripts/heldout_cases.py` (`wheels`, `pick`, `toml`), on a clone of `github/advisory-database` at `601dd2b0d637` (2026-12-04). Nothing from a target was run: `ast` parses the snapshots, and `alien-hunt pool` only reads the files. `select` and `snapshot` ran on the host with the system Python and the standard library, because they need `gh`; the rest ran in the container (`scripts/ah-container.sh`).

| Step | Left |
| --- | --- |
| Reviewed, not withdrawn, PyPI, a fix commit in the package's own repository | 4009 |
| Published after `T` | 995 |
| Drawn by `select` (seed 0, one per repository, at most a quarter of the draw from a CWE family); the fix changes a non-test `.py` file | 150 |
| First fix commit dated after `T` (see below) | 85 |
| Snapshotted (13 repositories were over 300,000 KB and were left out) | 72 |
| At most 50,000 lines of library Python (`.py` outside tests, docs and examples) | 52 |
| Not already in a case file of this repository (joserfc's, PyJWT's: 3 ids; one of the 52 was joserfc's) | 51 |
| `pool_ceiling`: the fix changes a function that exists in the vulnerable tree | 49 |
| The fix changes at most 10 functions (see below) | 42 |
| `drawn_hit` above 0 over 20 seeds | 19 |
| The library's release nearest the commit has a pure-Python wheel, and every declared dependency has a wheel for CPython 3.12 on the machine's architecture, uploaded on or before the commit | 16 |
| `alien-hunt pool` runs and yields pairs | 16 |
| Seeded draw (seed 0): at most 3 per CWE family, one per repository | 12 |

`heldout_cases.py pick` prints the same steps from 52 on; the fix-date step is a no-op there (19 and 19) because the manifest was already cut at it.

## Where this departs from the brief, and what it cannot do

- **The fix date filter is an addition.** The brief asks for advisories published after `T`. A first draw of 60 gave 12 cases, and 5 of them had their first fix commit before `T`, so the fixed code was public before the cut-off even though the advisory was not. I required the first fix commit to be after `T` as well and drew 150. The 5 are not in the set. The brief's own filters alone would have kept them.
- **The fix size cap is an addition.** The first draw with the fix date filter included Guard-Core's GHSA-w7wg-6q7v-44f2, whose fix changes 608 functions: "a function the fix changed" would be almost any function there. I capped the fix at 10 changed functions (most survivors changed 7 or fewer) and drew again. The cap was set before any model call, from the counts alone. It leaves out 7 of the 49 cases that reach that step, and makes the targets small.
- **Earlier manifests were not available.** The brief asks to leave out IDs from the tuning and held-out manifests of `reports/offline-tune`. Those manifests are not in the repository and not on this machine, so only the ids in `cases/*.toml` (the earlier case runs) are excluded. About 100 held-out cases were drawn from advisories published from 2025-01-01 to 2026-11-18, and some of the cases here may be among them. That split chose pool variants, not anything this test measures, but it is a leak the brief meant to close.
- **Reachability is a condition.** Every case has `drawn_hit` above 0: the pool can reach a function the fix changed. The test asks which rule picks well among candidates that include one, not whether the pool gets there. `drawn_hit` is the share of 20 seeds whose 20 kept pairs include such a pair; it is high for most cases (column below), so for many of them nearly any draw reaches the fix.
- **Fix size.** The column "Functions changed" counts the functions the fix changed (`targets` in `selection.json`). Even under the cap, a fix that changes ten functions is an easier target than one that changes one. The table shows the count so the analysis can too.
- **Commit date, not vulnerable commit date.** The wheel check uses the first fix commit's date. A run uses the vulnerable commit's date, a little earlier, so a wheel uploaded in between would be found by the check and not by the run.
- **A library with a C extension is out**, because confirmation mounts the checkout as it is and builds nothing.
- Some libraries are small and obscure. Their names, not only their code, are unlikely to be in any training set, which is good for the test and says nothing about how the tool does on well-known libraries.

## The cases

| Advisory | Repository | CWE family | Published | First fix | Library lines | Functions changed | `drawn_hit` | Dependencies with wheels |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| GHSA-3jp2-3mrg-2vxc | oauthlib/oauthlib | authn-authz | 2026-10-27 | 2026-10-31 | 12492 | 6 | 0.15 | 0 |
| GHSA-3qgw-g8j9-rcg4 | python-semver/python-semver | resource-exhaustion | 2026-12-01 | 2026-11-26 | 1635 | 3 | 0.85 | 0 |
| GHSA-4h8q-hh2j-755w | ahujasid/blender-mcp | path-and-file | 2026-07-24 | 2026-07-20 | 4652 | 1 | 1.00 | 30 |
| GHSA-4j63-6c4x-wfg4 | facelessuser/soupsieve | resource-exhaustion | 2026-11-13 | 2026-09-23 | 4363 | 5 | 1.00 | 0 |
| GHSA-5639-2j2p-m4mx | sqlalchemy/mako | path-and-file | 2026-10-05 | 2026-09-22 | 8292 | 1 | 0.25 | 1 |
| GHSA-859w-52fx-hcm6 | hitoshyamamoto/soapbar | crypto-and-tls | 2026-11-24 | 2026-07-03 | 8082 | 1 | 1.00 | 1 |
| GHSA-cp25-j9x5-p5xm | urwid/urwid | injection | 2026-11-09 | 2026-07-24 | 31487 | 1 | 1.00 | 2 |
| GHSA-f858-585q-v7xp | flex-analytics/flexviz | injection | 2026-12-01 | 2026-09-27 | 16164 | 1 | 0.60 | 23 |
| GHSA-fr3h-cpq2-9496 | SpamScope/mail-parser | path-and-file | 2026-11-16 | 2026-08-08 | 2207 | 2 | 1.00 | 0 |
| GHSA-h2r5-x5m7-3935 | python-social-auth/social-core | crypto-and-tls | 2026-10-28 | 2026-10-20 | 20837 | 3 | 0.05 | 14 |
| GHSA-mm57-4v3p-rchx | pyasn1/pyasn1 | resource-exhaustion | 2026-10-30 | 2026-10-27 | 11560 | 1 | 0.05 | 0 |
| GHSA-pj7p-238h-76pv | django-cms/djangocms-moderation | info-disclosure | 2026-11-19 | 2026-07-03 | 5743 | 4 | 0.95 | 16 |

Run order, model and settings are fixed in `reports/heldout-arms/PLAN.md`.

## Files

- `GHSA-*.toml`: the cases.
- `manifest.jsonl`: the 85 resolved cases whose first fix is after `T`, from `bench_cases.py select` (before the size and wheel filters).
- `pool-ceiling.json`: `pool_ceiling.py measure` on the 52 small snapshots, 20 seeds, with each case's `drawn_hit`, `pool_size` and the fix functions.
- `wheels.json`: the wheel check on those 52.
- `pool.json`: the `alien-hunt pool` check (JSON from id to the number of pairs, or the error) on the 22 cases that had passed the filters before it at the time, which is more than the final 16: it was run before the fix size cap and the exclusion of joserfc's case.
- `selection.json`: the funnel and the 12 cases drawn, with their manifest records.

To redo the selection: `bench_cases.py select ... --after 2026-06-30 --fresh 150 --per-repo 1 --family-share 0.25 --seed 0`, `snapshot ... --split fresh --max-repo-kb 300000`, then `heldout_cases.py wheels`, `pool_ceiling.py measure`, `heldout_cases.py pick ... --fixed-after 2026-06-30 --exclude-known cases --max-targets 10 --seed 0 --count 12 --per-family 3` and `toml`. GitHub answers change as repositories do, so a rerun can differ.

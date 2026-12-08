# Pre-registration: does the score choose anything? 12 held-out libraries

**Registered 2026-12-08 by committing and pushing this file and stamping it with OpenTimestamps (`PLAN.md.ots`). No paid call was made before that.**

Drafted 2026-12-05, finalised 2026-12-08, before any result exists. Everything below is fixed at registration. Later changes go in *Deviations* only, each with a date and a reason.

## Question

In alien-hunt's `--arms` comparison, does choosing hunts with the combined score (β = 0.7) find more than choosing with coherence alone, or at random, under the same number of hunts? The README leaves this open: one library, one seed, 10 hunts per rule.

## Cases and order

The 12 cases in `cases/heldout-2026/` (advisories published and first fixed after the model's training cut-off, `T = 2026-06-30`; the README there has the filters and what they leave open).

Run order: the ids sorted, then `random.Random(20261205).shuffle`:

1. GHSA-5639-2j2p-m4mx (the pilot)
2. GHSA-4h8q-hh2j-755w
3. GHSA-f858-585q-v7xp
4. GHSA-3qgw-g8j9-rcg4
5. GHSA-mm57-4v3p-rchx
6. GHSA-4j63-6c4x-wfg4
7. GHSA-859w-52fx-hcm6
8. GHSA-fr3h-cpq2-9496
9. GHSA-pj7p-238h-76pv
10. GHSA-h2r5-x5m7-3935
11. GHSA-cp25-j9x5-p5xm
12. GHSA-3jp2-3mrg-2vxc

Every case is conditioned on the pool being able to reach a function the fix changed (`drawn_hit` above 0 over 20 seeds). The question is therefore which rule picks well **among reachable candidates**, not whether the pool reaches the fix.

## Model and settings

- Chat: `claude-sonnet-5-5` through Anthropic's OpenAI-compatible endpoint (`temperature = false`, `plain_temperature` default 0.8, `max_tokens_per_hunt` 8000, `container_image` python:3.12-slim). Adaptive thinking is on and cannot be turned off for this model; its tokens are billed and may or may not be in the reported usage.
- Embeddings: `text-embedding-3-small` at OpenAI, with its own key. Anthropic's API has no embeddings endpoint (`/v1/embeddings` returned 404 on 2026-12-08), so the Anthropic keys cannot serve this role. It is the model every earlier run used.
- Keys: two Anthropic keys, one for the runs (chat) and one for the blind labelling sessions, so the spend of the two can be told apart in the console; and one OpenAI key for embeddings. They live in the environment only.
- Config file SHA-256: `ab01444c616a76a3f43b8e27a71f535346c77026e1463d85b317c3064624e581` (`alien-hunt.toml`, which stays out of the repository because it is gitignored).
- alien-hunt commit: `6f7ce0671b04375cc2b5cf8e053577e5f8629d0e` (`master` after PRs #14, #15 and #16), run through the container runner `scripts/ah-container.sh` with `--cache cache`.
- `alien-hunt run URL --commit <vulnerable> --known cases/heldout-2026/<id>.toml --arms 10 --budget 4 --seed 0 --cache cache` for the main pass, and the same with `--seed 1` for the second pass.
- Scanners: none is installed in the container, so no scanner text enters the habit set, in any run.
- Seed 1 shares the three plain reviews, the invariant filter and the habit embeddings with seed 0 through the cache. It re-draws the pool, so it pays again for mechanism proposals, for ratings of candidates seed 0 never drew, and for its hunts.

## Primary outcome

For each case and each selection rule (combined, coherence, random), **1 if one of that rule's hunts produced a claim that**

1. is confirmed by the current check on the vulnerable commit,
2. is refused on the fix commit by `alien-hunt replay <run> --against <fix>` (verdict "fixed there"; a refusal because the function was removed or renamed counts as refused, and is reported), and
3. names a function that the fix changed (below),

else 0. A candidate picked by several rules is hunted once and counts for each rule that picked it, as the README's table does. A case's outcome is for seed 0 alone.

"Names a function the fix changed": a function in the claim's `functions` equals a changed function's qualified name, or ends with `.` plus it (`pkg.mod.Class.method` matches `Class.method`), and the claim's `files` is empty or lists the changed function's file. The changed functions are the `targets` in `cases/heldout-2026/selection.json` (from the fix diff).

## Secondary outcomes

Reported, never tested for significance:

- Real issues per rule, from blind labels (below).
- Confirmed issues per USD per rule.
- Confirmed issues in functions no plain review named.
- The two-seed version of the primary outcome: 1 if either seed's hunts qualify.
- The cost of each case, and what the cache saved.

## Analysis

1. A per-case table: case, family, `drawn_hit`, USD, and the primary outcome for each rule.
2. Two paired comparisons across cases, **combined vs coherence** and **combined vs random**: among the cases where the outcome differs, an exact two-sided binomial sign test at p = 0.5. Cases where both agree are dropped and counted.
3. Nothing else is tested for significance.

With 12 cases the test has low power: even if the combined rule wins every case that differs, it needs at least 6 such cases to reach p < 0.05 (two-sided) against one rule. A null result is a result and will be reported as "not detectably different", with the table.

## Blind labelling

As in the README. For each run, labels come from `local/arms-to-label.jsonl` only, before anything else in the run folder is opened (no `REPORT.md`, no `06-arms.json`, no `usage.json`). A separate model session (a fresh `claude-sonnet-5-5` context through the same endpoint) sees only that sheet and the library source at the vulnerable commit and marks each claim `real` or `not`. The labeller is a different context from the hunter, not a different model, which is a limit. Carlo hand-checks a random 20% of the labels (drawn with a seeded RNG, seed 1), and the agreement is reported. The labelling cost is in the ledger.

## Money and stopping rules

- Ledger: `local/ledger.csv` (`timestamp, phase, run_dir, case_id, seed, usd_reported`), taken from each run's own report. Every paid call passes `--budget`.
- Cumulative spend never passes 65 USD. If a run ends with the ledger above 60 USD, paid work stops and the analysis starts.
- Plan: pilot 4, seed 0 on the other 11 cases at `--budget 4` each (33), seed 1 on as many cases as fit in plan order (15), labelling (3), contingency (10), never spent (5).
- Pilot: the first case with `--budget 4`. If it costs more than 4 USD, `--arms` drops to 6 for every case (a deviation, not a rerun). A run that costs more than twice its estimate stops the work for Carlo.
- A case whose run ends early on errors is reported, not rerun, unless the error is a bug in alien-hunt. Then the bug is fixed, the fix is recorded below, and that case is rerun once.
- A run cut short by the budget is marked so in the table.

## Disclosure

A confirmed defect that matches no published advisory appears only as an alias (`AH-n`) and a class. No reproducer, function name or claim text for one is committed or sent anywhere. If one looks like a real, unreported vulnerability in a current release, it is reported to Carlo privately.

## Deviations

*None yet.*

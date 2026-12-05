# alien-hunt

`alien-hunt` looks for defects that a plain review of a repository does not already produce, then checks whether a reproducer can actually observe them.

**Status:** a research prototype, tried on three Python libraries so far (results below). A run spends money on a model API (0.5 to 1.5 USD in those runs) and executes reproducers the model wrote, inside Podman with no network.

The score is the cheap version of the sampler in [The Alien Space of Science](https://arxiv.org/abs/2603.01092) ([code](https://github.com/alejandrohdez00/alien-space-of-science), MIT). There is no trained coherence or availability model. A candidate triple is

```text
score = (1 - β) · z(coherence) + β · z(unavailability)
unavailability = 1 - max cosine similarity to the plain-review claims
```

Candidates are built from atoms of the library itself (not its tests, docs or examples): a source and a sink or invariant that live in the same file, else the same top-level folder; the model picks up to three of the 62 mechanisms that could join them, and one more is drawn at random, so the pool keeps some unlikely ones. Only candidates rated `min_coherence` (default 3) or more are hunted, in order of that score (`--arms`, below, is the exception). Coherence is a 1–5 rating from the configured model, given the code around the source and around the sink or invariant. Unavailability is embedding distance from the texts that three plain reviews (and any local scanners) already produced. The run keeps the top 20 at β = 0.7 and also stores the ranking at β = 0.4.

## What is measured

`out/<run>/REPORT.md` records:

- confirmed claims and USD for the plain reviews, and the same for the directed hunts; claims on one side that share a function count once when they also have the same class or near-identical text
- confirmed claims per USD on each side
- how many functions both sides' confirmed claims share (their names stay in `out/<run>/local/detail.json`)
- how many of the top candidates the directed hunt judged incoherent, and that fraction among the ones rated 4 or 5

A claim counts only when its reproducer imports the repository, enters a function the claim names, prints `DEFECT-OBSERVED` from a branch that a repository result or exception decides, and exits 0. A script that only calls something and exits 0 does not count: on one run that older check confirmed 7 claims that were 3 trivial behaviours. A script that reads source text does not count either, nor one that uses what reads it or gets around the trace (`inspect`, `ast`, `mock`, `sys.settrace`, `os._exit` and a few more).

What "decides" means, checked on the script's syntax tree before anything runs:

- The branch is an `if` whose test reads a repository name or something a repository call returned (a name assigned only from such values, or a list the script starts empty and feeds only with them, or a helper the script defines that calls the repository); or an `except`, or the `else` of a `try`, whose body calls the repository and raises nothing itself; or a print after such a call in a `try` body that has a handler.
- The test must not come out the same whatever the call returned: a constant, `x or True`, `x == x`, `len(x) >= 0`, `__name__`.
- Every mention of the marker must be such a print. One honest print does not excuse a second that always runs.
- The script may not patch, shadow or subclass the repository, call `setattr` on it, or edit a value a repository call returned. A test of code the script replaced tests the script.

The trace, which runs in the container, counts a function as entered by file and line, not by name. `Class.fn` means that class's `fn`, and a name with no definition of its own (a method inherited from a base) is matched by its bare name. Functions that run while an import is in progress do not count, nor does code the script compiles under a library path, nor a function outside the library files (tests, docs). Calls from threads are traced.

This shows that the script tested something the repository did, and that the test came out; it is no proof of a defect. What the check does not stop, found by reading it from outside (`reports/offline-tune/SUMMARY.md` has the scripts):

- **A test that comes out true for correct behaviour.** An inverted comparison (`len(got) == 3` printed when the call is right), `is not None`, `type(got) is list`, `isinstance`. Telling these from a real defect takes a differential run: the same script must stay silent against a fixed version. Where a fix exists, `alien-hunt replay --against` is that run (see [Replay](#replay)).
- **A correct rejection reported as a defect.** `try: f(None)` with `except TypeError: print(...)`, a broad `except Exception`, and a print after a call that did not raise have the same shape as the claims worth making: that the call should have raised, or crashed on valid input.
- **Arguments that test nothing.** A default or stub argument whose output is then compared with a literal.
- **A claim that names several functions counts when any one ran,** and an inherited method is matched by its bare name, so a base-class constructor run by another class counts.
- **A marker built from pieces,** printed beside an honest print that never runs.
- **The script shares its process with the trace.** The blocked modules and attributes stop the obvious routes to forging it; a script written to fool the trace could still. That route was not tested in the offline round that tightened the check.

Confirmation runs in Podman with `--network none`, the checkout mounted read-only, and third-party dependencies installed from wheels uploaded on or before the commit: the declared ones, the packages the reproducers import, and their own dependencies (read from each wheel's METADATA). A package with no such wheel, or whose wheel does not match the index's sha256, is named in the log and left out. If the install fails, the reproducers run without any wheels, and a refusal says why. Nothing is built from source.

The run stops before the next paid call once 80% of `--budget` is spent. A plain review or a hunt that fails on a model error is skipped and named in the report, and three in a row end the search. However the search ends (the budget, model errors, an unexpected error, Ctrl-C), the claims it collected are confirmed and reported. Claims are also appended to `out/<run>/local/claims.jsonl` as they arrive, reproducers included, so a run that is killed outright keeps them.

## Run

You need Python 3.11 or later, `git`, and [Podman](https://podman.io/) (rootless is enough). Without Podman a run still spends its budget on the reviews and hunts, then refuses every claim.

```bash
pip install -e .
cp config.example.toml alien-hunt.toml
export ALIEN_HUNT_API_KEY=...   # name is api_key_env in the config; the value stays in the environment

alien-hunt run https://github.com/jpadilla/pyjwt \
  --commit 98620ab2a396a5c887a494259d49552c2093e1ad \
  --budget 5 \
  --known cases/pyjwt.toml

alien-hunt run https://github.com/mbr/asciitree \
  --commit fcde62d5c0f1e5c36dc0100265b3c735ca9673a2 \
  --budget 5

alien-hunt run https://github.com/authlib/joserfc \
  --commit 26a10275e88276184f91ae2a6409647bfac7fea5 \
  --budget 4 \
  --known cases/joserfc.toml
```

To keep the host untouched, `scripts/ah-container.sh alien-hunt …` (or `python -m pytest`) runs everything in a Python 3.12 container on the Podman machine. The confirmation containers it starts are siblings, through the machine's socket, and the repository is mounted at the same absolute path inside and outside. On macOS that needs the repository under a directory the machine shares (`/Users`). The runner's first use creates `local/venv`, which is gitignored.

To see what a run would work with before paying for it, `pool` prints the atoms it keeps and the pairs it would draw, with no model, no API key and no cost (`--json` for the raw list):

```bash
alien-hunt pool https://github.com/mbr/asciitree --commit fcde62d5c0f1e5c36dc0100265b3c735ca9673a2
alien-hunt pool --local path/to/checkout --seed 1
```

Its invariants are not filtered by the model, so a run's pool is the same or smaller.

Every run pays for its plain reviews and its candidate pool again, even on the same commit and model. `--cache DIR` keeps the stages that do not depend on `--seed`: the plain reviews, the embeddings of their claims, the invariant filter and the coherence ratings (looked up by what the candidate says and the code around it, not by its `c000` id, which changes with the seed). A second seed then pays only for the ratings of candidates the first never drew, the mechanism proposals and the hunts. Hunts are never cached. The cache is off unless `--cache` is given, and `--no-cache` overrides it. The key holds the repository, the full commit, a hash of the tree, both models, the config fields that change a prompt or a reply (`temperature`, `plain_temperature`, `max_output_tokens`, `max_tool_rounds_review`, `coherence_batch`), the version and a hash of the prompt code. A run that reads the cache says so in `REPORT.md` and `run.json`, with the run that paid. Two seeds that share their reviews share their luck too: the three plain reviews are sampled once. Anthropic's OpenAI-compatible endpoint has no prompt caching, and its batch discount (50%) is in the native API only; neither is used here.

The first commit is PyJWT 2.3.0, before the public fix for GHSA-ffqj-6fqr-9h24. The allowlist lets the report cite that advisory when a confirmed claim has class `key confusion` and touches the listed symbols. The second target is [asciitree](https://github.com/mbr/asciitree) at `fcde62d5c0f1e5c36dc0100265b3c735ca9673a2`: pure Python, tests in tree, 91 GitHub stars, and no OSV advisory at the time it was pinned. Its report uses aliases only.

joserfc needs Python 3.11 or later, so its run needs `container_image = "docker.io/library/python:3.12-slim"`. Its commit is the parent of the first fix for its two denial-of-service advisories (GHSA-jpxq-7h8p-2q76 and GHSA-9pg5-8c7x-5hfx).

A case file's `url`, `commit` and `budget` record the run for the reader: the CLI takes them as arguments and reads only the advisories from `--known`. These commands are the case studies. They send the target tree only to the endpoints in `alien-hunt.toml`. The run folders stay out of this repository; the results are summarised below.

Chat and embeddings both use that OpenAI-compatible endpoint, unless the config has an `[embedding]` table. Then embeddings go to that table's `base_url` and `model`, with the key in its own `api_key_env`. Use it when the chat provider has no embeddings API (Anthropic's OpenAI-compatible endpoint, for one) or when the two roles should use two keys. If the endpoint used for embeddings has none, the run stops. Prices in the config are USD per million tokens and are what the budget uses. Every key the run uses is filtered from logs and redacted from the report. Chat requests send `temperature = 0` unless the config sets another value, or `temperature = false` for a model that refuses the parameter (Claude Sonnet 5.5 through Anthropic's OpenAI-compatible endpoint, for one). The plain reviews send `plain_temperature` (default 0.8), so that their three passes are not one review made three times; `plain_temperature = false` has them use `temperature`, and `temperature = false` wins over both.

A review or a hunt gets a last turn that can only submit (on its last round, or once 75% of its token cap is used), and a reply cut at `max_output_tokens` (default 4000) is asked again once, with at most three claims. So is a `submit_claims` call that cannot be read (invalid JSON, `claims` not a list, no complete claim): it is never taken for an empty answer. A tool's error goes back to the model as text. `search` skips symlinks and anything that resolves outside the checkout, refuses absolute globs and `..`, and matches only the first 500 characters of a line. A coherence batch that does not parse is asked again in halves. The report says how many claims each side made, how many coherence ratings parsed, and how many top candidates got a verdict.

The wheels are for the container's CPython: `container_image` names it (`python:3.12-slim` fetches cp312 wheels). When no candidate reaches `min_coherence`, the best `fallback_hunts` (default 3) rated 2 are hunted instead. A known advisory is cited when a claim's class shares a word with the advisory's `class` or one of its `classes`, and a symbol names one of the claim's functions or files.

Both containers that touch model-written code (the reproducer and the offline wheel install) run with no network, all capabilities dropped, no privilege gain, and pids, memory and CPU limits, and a container that times out is killed. On a rootless host the limits need the `memory` and `cpu` cgroup controllers delegated to the user: check with `podman run --rm --memory=2g --cpus=1 <container_image> true`. Where they are not, the containers do not start and every claim is refused with that reason.

## Results so far

Nine runs on 2026-10-30, all with Claude Sonnet 5.5 for chat and `text-embedding-3-small` for embeddings. Together they logged about 10.7 USD at list prices. Several runs exposed a fault in the tool, fixed before the next run. All of them used the older check (a call and exit 0), so their confirmed counts have not been tested against the current one.

- **PyJWT 2.3.0, 4 runs.** The plain reviews never reported GHSA-ffqj-6fqr-9h24 (CVE-2022-29217, an ssh-ed25519 public key accepted as an HMAC secret). The directed hunts claimed it in run 3, where confirmation stopped on the missing `cryptography` extra (a replay with it installed confirmed both claims), and confirmed it in run 4. The CVE is public, so the model may have recognised it rather than found it.
- **asciitree, 1 run.** No candidate reached the coherence floor and nothing was hunted. That run added the fallback to the best candidates rated 2.
- **joserfc, 3 complete runs and 1 cut short when the API credit ran out.**
  - A directed hunt confirmed that `JWTClaimsRegistry.validate_exp` accepted a token whose `exp` equals the current time, against RFC 7519 §4.1.4. It was still present upstream and was sent as [authlib/joserfc#109](https://github.com/authlib/joserfc/pull/109).
  - A plain review confirmed that `validate_iss` reported the wrong claim name. Upstream had fixed it independently after the pinned commit.
  - Neither advisory was found. The sinks and mechanisms for that kind of defect were added afterwards. In the last run they reached the candidate pool, but the sampler drew no candidate in the advisories' functions.
- Other confirmed claims were minor and aren't listed.
- **joserfc, 1 more run on 2026-11-02, with the current check (1.98 USD).** 9 candidates were hunted, against 1 in the run before it. The plain reviews found the `validate_exp` bug again, and the first version of the current check refused it because its marker sat in a `try` body, which is why that form now counts. Replayed in Podman with no model calls, all 6 of the run's claims confirm. The 2 from hunts, read by hand, aren't worth reporting: a marker in the right place does not make a claim a defect. Neither advisory was hunted.
- **joserfc, 1 run on 2026-11-22 with `--arms 10` (alien-hunt 0.2.0, Claude Sonnet 5.5, 1.43 USD).** For the first time a directed hunt confirmed one of the two advisories, GHSA-jpxq-7h8p-2q76: its reproducer passes 200,000 recipients to `extract_general_json`, which processes all of them. `replay --against` the advisory's fix (`d6dc8df`) refuses that claim, so it is specific to the defect the fix removed. The advisory was public before the run, so the model may have known of it. The other advisory (GHSA-9pg5-8c7x-5hfx) was claimed and not confirmed. Of the other confirmed claims, AH-1 (state-mutation, plain) and AH-4 (unbounded-allocation-before-size-check, directed) still print the marker on upstream joserfc at `e65b379`; whether either is a defect has not been decided. The selection comparison is under [Does the score choose anything?](#does-the-score-choose-anything)

## Replay

A run saves every claim it makes, reproducer included, in `out/<run>/local/claims.jsonl`, and what it ran on in `out/<run>/run.json`. `replay` confirms those claims again with the current check. It makes no model call and needs no API key.

```bash
alien-hunt replay out/<run>                                  # the same commit, with today's check
alien-hunt replay out/<run> --against <fix-sha>              # and the confirmed ones on a second commit
alien-hunt replay out/<old-run> https://github.com/owner/repo --commit <sha>   # a run from before run.json
```

With `--against` (or `--against-local PATH`) each claim confirmed on the run's commit is confirmed again on the second tree, typically the commit that fixed an advisory:

- **fixed there**: it confirms on the vulnerable commit and is refused on the fix. Read the refusal: a fix that removed or renamed the function also refuses.
- **fires there too**: it still prints the marker on the fixed code. Either the defect is still there, or the test comes out true for correct behaviour, the case the check alone cannot tell apart.

The table shows claim ids (the ones `arms` uses), sides, classes, verdicts and reasons, never claim text or reproducers. The details go to `out/<run>/local/replay-<time>.json`. Reproducers run in Podman, as in a run, with the run's container image unless `--image` says otherwise.

The runs under [Results so far](#results-so-far) used the older check. Their folders are not in this repository; `replay` is how to re-check them.

## Does the score choose anything?

Not so far. In the five runs whose records show what was hunted (the fourth on PyJWT and four on joserfc), the hunted set is exactly the candidates at or above the floor, and the limit of 20 never cut any. So the floor chose, and the unavailability term only set the order. The results above came through the floor. The paper's author [suggested the test](https://github.com/alejandrohdez00/alien-space-of-science/issues/2): the combined score against coherence alone and a random draw, under the same investigation budget.

`--arms N` runs it. It has been run once, on joserfc on 2026-11-22, with 10 hunts per rule; nothing was cut short, and the whole run cost 1.43 USD:

| Rule | Hunts | USD | Above the floor | On an advisory | Claims | Confirmed issues | Advisory confirmed | Real |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| combined | 10 | 0.28 | 6 | 6 | 4 | 2 | GHSA-jpxq-7h8p-2q76 | 1 |
| coherence | 10 | 0.29 | 9 | 4 | 6 | 3 | GHSA-jpxq-7h8p-2q76 | 3 |
| random | 10 | 0.26 | 3 | 4 | 3 | 3 | GHSA-jpxq-7h8p-2q76 | 2 |

The 30 picks were 20 distinct candidates, and 3 were picked by all three rules. The advisory claim came from one of those 3, so it counts for every rule. The six hunt claims were labeled blind by a separate model reviewer, not a person: it saw only the shuffled label sheet and the library's source at the commit, and marked three real (the advisory, a NaN `exp` that never expires, and a token accepted when `exp` equals now) and three not. The last real one is a claim the check refused, which is why refused claims are labeled too. On this run coherence alone found all three real issues, a random draw two, and the combined score only the shared advisory pick. With 10 hunts per rule on one library that says little either way. The command:

```bash
alien-hunt run https://github.com/authlib/joserfc \
  --commit 26a10275e88276184f91ae2a6409647bfac7fea5 \
  --budget 5 \
  --known cases/joserfc.toml \
  --arms 10
```

- The floor is off, and each rule picks N from the same pool: `combined` by the score at β = 0.7, `coherence` by the rating with ties broken at random, `random` a draw. The reviews and the pool are paid once.
- What the rules share is a number of hunts, not USD. The table shows what each one cost.
- A pick two rules share is hunted once and counts for both, with its full cost. The rules take turns, but a run cut short by the budget or an error is not a fair comparison, and `alien-hunt arms` says how many were.
- On the last joserfc run the reviews and the pool cost 1.50 USD and a hunt about 0.05 USD, so `--arms 10` should cost at most about 3 USD, if low-rated candidates cost the same to hunt. The first one cost 1.43 USD in all.

`REPORT.md` gets a table of counts, and `06-arms.json` holds which rule picked what. "Confirmed" alone is a weak outcome, as the run above shows, so `local/arms-to-label.jsonl` lists every hunt's claim, refused ones too, shuffled and without its rule. Label them from that file alone, before reading the report or anything else in the run's folder, which can tell a claim's rule. The labels are a JSON file from claim id to `"real"` or `"not"`. Then add up the runs:

```bash
alien-hunt arms out/<run-a> out/<run-b> --labels labels.json
```

The table counts hunts and USD; hunted picks above the floor and on an advisory; claims; confirmed issues, and those whose functions no plain review named; advisories claimed and confirmed; and, with labels, real issues. Issues merge within a rule, not across rules. One random draw on one library says little: use several libraries, or several `--seed`s, which also redraw the pool.

## Tests

```bash
pip install -e ".[test]"
python -m pytest
```

`tests/fixtures/samplelib` is a library we planted:

- `load_config` unpickles caller bytes. The scripted plain review returns this claim.
- `allocate` documents that the result length equals `n` for `n >= 0`, and `allocate(0)` returns `[0]`. The scripted directed hunt returns this claim only when the prompt is about that invariant.

That test checks the pipeline split. It does not show that a live model misses `allocate`. The Podman test runs the fixture reproducer when `podman` is installed and skips otherwise.

## Boundaries

Public GitHub repositories, or a local tree via `--local`. The tool does not push, open issues, or comment. The API key is read from the environment variable named in the config and is redacted from logs and from the report. `out/` is gitignored. Full reproducers stay in `out/<run>/local/`. In the report, a confirmed defect outside a public advisory is an alias (`AH-1`, …) and a class. Publishing anything beyond that is a person's decision.

## Credits

The idea of sampling coherent but unavailable directions, and of ranking them by coherence and distance from what is already produced, comes from [The Alien Space of Science: Sampling Coherent but Cognitively Unavailable Research Directions](https://arxiv.org/abs/2603.01092) and its [code](https://github.com/alejandrohdez00/alien-space-of-science) (MIT). alien-hunt applies it to defects in code, with a model's ratings in place of the paper's trained models.

## License

MIT. See [LICENSE](LICENSE).

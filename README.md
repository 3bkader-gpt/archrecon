# ArchRecon

**A policy-first reconnaissance pipeline that turns public bug bounty scope into a ranked, human-verifiable testing queue.**

It is a reference implementation of a policy-first recon design. Read the
disclaimer before you run anything.

---

## Overview

Bug bounty hunters often test the same handful of programs, and manual recon does
not scale. ArchRecon is an answer to one question:

> *"Given hundreds of in-scope programs, where should a human look first today?"*

It does four things:

1. **Collect** programs and scope from public bug bounty sources.
2. **Recon** only the assets a program's rules allow, at a rate the rules permit.
3. **Rank** the discovered surface with heuristics and an optional LLM triage step.
4. **Monitor** changes over time and report only what is new or interesting.

Everything the pipeline finds is a *lead*, not a finding. A human must verify each
lead manually before reporting it.

---

## Architecture

The core is a linear, checkpointed pipeline. Each stage writes a file that the next
stage reads, so a stage can be re-run alone and a failed run resumes where it stopped.

```
sources/*.py        →  data/*_programs.json      raw program + scope data
      ↓
pipeline/parse_targets.py   →  run/out/targets.jsonl
      ↓                        normalise scope, parse RoE, set automation policy
pipeline/recon.py           →  run/recon/<handle>/signals.jsonl
      ↓                        subfinder + httpx, rate-limited, scope-checked
pipeline/rank_targets.py    →  run/out/potential_report.md
      ↓                        heuristic score + optional LLM re-rank
pipeline/diff_monitor.py    →  run/out/changes.md (+ optional Telegram alert)
                                 compare against the previous snapshot
```

### Stage 1 — `parse_targets`

Merges every source into one record per program. It normalises in-scope hosts,
wildcards, out-of-scope entries and bounty eligibility. It reads the program policy
text and classifies automation as `allowed`, `restricted`, `forbidden` or `unknown`.
It also extracts an explicit request-per-second limit from the policy text when the
program states one.

### Stage 2 — `recon`

Runs `subfinder` and `httpx` on the in-scope roots. Before any request, each target
passes the policy gate. Rate limits come from the program policy, not from a global
setting. Results are normalised into JSONL signals with status, title, technology,
port and redirect data.

### Stage 3 — `rank_targets`

Scores each host from `config/config.json` weights: environment keywords, admin and
infra keywords, authentication walls, 5xx responses, interesting technology,
non-standard ports and JSON APIs. An optional LLM pass can re-rank and explain the
top of the queue. The output is a Markdown queue for a human.

### Stage 4 — `diff_monitor`

Compares the current signal set with the previous state and writes
`run/out/changes.md`. Only new hosts, new ports and changed titles or technologies
appear. Optional Telegram delivery uses a critical-only alert gate with
deduplication.

### Deep-dive modules

`deepdive/deepdive.py` holds focused modules that run on top-ranked hosts:

| Flag | Module |
|---|---|
| `--js` | JavaScript endpoint and secret mining |
| `--sourcemaps` | source map discovery and cross-reference |
| `--archive` | web archive URL discovery |
| `--visual` | screenshot grid |
| `--cloud` | cloud bucket discovery and classification |
| `--params` | hidden parameter discovery |
| `--apis` | GraphQL and OpenAPI discovery |
| `--asn` | declared-IP and shadow-IT sweep |
| `--mobile` | APK/IPA analysis |
| `--iac` | Docker Hub and GitHub infrastructure config hunting |
| `--postman` | public Postman workspace hunting |

### AI triage layer (`ai/`)

`ai/cognitive_client.py` speaks the OpenAI-compatible chat completions API, so it
works with OpenAI or any compatible endpoint. A key pool rotates keys on failure.
Above it sit an agent loop with tool calling, a critic gate that rejects weak
hypotheses, a false-positive filter, a memory store, and report drafting.

All target data sent to the model is wrapped in untrusted-evidence markers and
sanitised, so a target cannot inject instructions into the analyst prompt. Internal
guidance is stripped from the model output before it is shown.

### Fail-closed safety design

The safety model is the interesting part of this project:

* **Policy gate before action.** `common.check_action_policy()` decides if an action
  is allowed. `forbidden` programs are blocked for every active action. `restricted`
  and `unknown` programs are dry-run for workflow probes unless explicitly opted in.
* **Scope check before first request.** A host must match the program scope and must
  not match an out-of-scope entry. Exact in-scope hosts win over broad wildcard
  exclusions.
* **No private-network probing.** Hosts that are private, loopback, link-local,
  CGNAT or reserved, or that resolve to such an address, are blocked.
* **Policy rate limits win.** An explicit limit in the program policy lowers the
  scanner rate. A global config value cannot raise it.
* **Discovery, not exploitation.** The pipeline collects evidence. It does not
  submit anything, and it does not claim a vulnerability without human review.

---

## Tech stack & requirements

* **Python 3.10+** (tested on 3.10 to 3.13), standard library plus:
  * `requests` — HTTP client
  * `pydantic` — typed AI handoff schemas
  * `urllib3` — transport tuning
  * `curl_cffi` — browser TLS fingerprint impersonation for the optional OPSEC mode
* **External tools on `PATH`:**
  * `subfinder` — subdomain discovery
  * `httpx` — HTTP probing
* **Optional:** an OpenAI-compatible LLM endpoint for AI triage. Without it, the
  pipeline runs on heuristics only.
* **Optional:** a compiled **ArchHunter** runtime for the Go DFD bridge. ArchHunter
  is a separate project and is **not** part of this repository. See
  [Scope](#scope-of-this-repository).

---

## Quick start

```bash
git clone https://github.com/<your-account>/archrecon.git
cd archrecon

python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
cp config/auth_sessions.example.json config/auth_sessions.json   # optional
$EDITOR .env
```

Run the pipeline stages in order:

```bash
python3 sources/h1_client.py             # or any other source in sources/
python3 pipeline/parse_targets.py
python3 pipeline/recon.py --handle target-handle
python3 pipeline/rank_targets.py
python3 pipeline/diff_monitor.py --notify
```

Run one deep-dive module on the top hosts:

```bash
python3 deepdive/deepdive.py --sourcemaps --top 25
python3 deepdive/deepdive.py --cloud --programs target-handle
```

Run the full test suite:

```bash
python3 tests/run_all.py
```

The nightly scripts (`scripts/run_nightly.sh`, `scripts/overnight.sh`,
`scripts/hot_watch.sh`) wrap the same stages for a cron job. They expect a Linux
host with the tools above and a populated `.env`.

---

## Configuration

* `config/config.json` — ports, threads, timeouts, ranking weights, keyword lists,
  deep-dive limits and the AI endpoint. Change behaviour here before changing code.
* `.env` — credentials and provider URLs. Never commit it; `.env.example` lists every
  supported variable with placeholder values.
* `config/auth_sessions.example.json` — template for authenticated testing with your
  own test accounts. The real file is git-ignored.
* `config/archhunter_wordlists/` — small wordlists used by the agent's bypass and
  IDOR checks.

Add a new source: write `sources/<name>_client.py` that outputs
`data/<name>_programs.json`, then register it in `pipeline/parse_targets.py`.
Add a new deep-dive module: write `module_<name>()` in `deepdive/deepdive.py` and
add a CLI flag.

---

## Repository layout

```
archrecon/
├── common.py              paths, config loader, policy gate, scope checks
├── sources/               program and scope collectors (HackerOne, Intigriti, Bugcrowd, ...)
├── pipeline/              parse → recon → rank → diff, plus scope and feedback modules
├── deepdive/              focused attack-surface modules
├── ai/                    LLM client, agent loop, critic gate, FP filters, memory
├── notify/                Telegram sender
├── config/                config.json, example auth sessions, wordlists
├── scripts/               nightly, overnight and deploy helpers
├── tests/                 17-phase unittest suite
└── ai_hunting_pack/repos/SecretSieve/   vendored third-party secret scanner (MIT)
```

`run/`, `data/`, `accounts/` and all `.env` files are git-ignored. They hold target
data and secrets and are never part of this repository.

---

## Scope of this repository

* **ArchRecon** (this repository) is the Python pipeline described above.
* **ArchHunter** is a separate Go project: the DFD and trust-boundary hypothesis
  engine plus its skill library. It is *not* included here. The bridge in
  `pipeline/arch_dfd.py` finds a sibling `ArchHunter` checkout or a compiled
  `bin/archhunter-runtime` and does nothing when neither exists. To publish
  ArchHunter, prepare it as its own separate release.
* **SecretSieve** is vendored third-party code under
  `ai_hunting_pack/repos/SecretSieve/` and keeps its own license.

---

## Disclaimer

ArchRecon is for **authorized security testing and education only**.

* Only test assets you are explicitly permitted to test, under a program's published
  rules or a signed agreement.
* You are responsible for staying inside scope, for the rate you send, and for every
  request your tooling makes.
* The pipeline reports leads. It does not confirm vulnerabilities. Verify every
  result by hand before you submit it.
* Do not use this software against systems you do not own or have no permission to
  test.
* The authors take no responsibility for misuse or for any damage caused by this
  software.

---

## License

MIT. See [LICENSE](LICENSE). Vendored third-party components keep their own license.

# ArchRecon

**A policy-first reconnaissance pipeline that turns public bug bounty scope into a ranked, human-verifiable testing queue.**

[![CI](https://github.com/3bkader-gpt/archrecon/actions/workflows/ci.yml/badge.svg)](https://github.com/3bkader-gpt/archrecon/actions/workflows/ci.yml)
[![CodeQL](https://github.com/3bkader-gpt/archrecon/actions/workflows/codeql.yml/badge.svg)](https://github.com/3bkader-gpt/archrecon/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

It is a reference implementation of a policy-first recon design. Read the
[disclaimer](#disclaimer) before you run anything.

---

## What it does

Given hundreds of in-scope programs, ArchRecon answers one question:

> *"Where should a human look first today?"*

1. **Collect** programs and scope from public bug bounty sources.
2. **Recon** only the assets a program's rules allow, at a rate the rules permit.
3. **Rank** the discovered surface with heuristics and an optional LLM triage step.
4. **Monitor** changes over time and report only what is new or interesting.

Everything the pipeline finds is a *lead*, not a finding. A human must verify each
lead manually before reporting it.

---

## Demo output

The demo runs the real stages on synthetic data. It needs no API keys, no
`subfinder`, no `httpx` and no network access:

```console
$ python3 scripts/run_demo.py
[+] Parsed 3 HackerOne programs (2 Paid, 1 VDP, 3 with network domains) -> run/out/targets.jsonl
    Recon modes: full=1  probe=1  passive-only=1

HANDLE                       TYPE  MODE       BOUNTY   WC  DOMAINS  POLICY
----------------------------------------------------------------------------------
example-bank                 PAID  full            0    1        2  allowed
example-labs                 PAID  passive         0    1        1  forbidden
example-shop                 VDP   probe           0    1        1  restricted

[+] 10 hosts scored -> run/out/potential.jsonl
[+] Top 10 -> run/out/potential_report.md & run/out/top_targets.txt
      88  https://admin.staging.target.example             env:staging, admin:admin, auth-wall:401(bypass-candidate)
      83  https://jenkins.internal.target.example          env:internal, infra:jenkins, title:dashboard
      59  https://api-staging.target.example               env:staging, api:api, json-api
      53  https://grafana.lab.example.com                  infra:grafana, title:grafana, tech:grafana
      43  https://dev.shop.example.com                     env:dev, tech:laravel
      13  https://shop.example.com                         tech:laravel
      12  https://checkout.shop.example.com                server-error:500
       3  https://target.example
       3  https://lab.example.com
     -20  https://vpn.target.example                       auth-wall:403(bypass-candidate), fp:waf-bot-challenge

[*] First run: baseline saved with 10 hosts (no alerts)
[+] 1 change(s) -> run/out/changes.md

$ cat run/out/changes.md
# Change Report

- **new_host** [example-bank] https://new-portal.target.example — status=200 title='Internal Portal - Preview'
```

Input: three synthetic programs with `allowed`, `restricted` and `forbidden`
automation policies. Output: a ranked queue, a change report, and the policy mode
that each program got. The example data lives in [`examples/`](examples).

---

## Architecture

The core is a linear, checkpointed pipeline. Each stage writes a file that the next
stage reads, so a stage can be re-run alone and a failed run resumes where it stopped.

```mermaid
flowchart TD
    S["Public scope sources<br/>HackerOne · Intigriti · Bugcrowd"] --> P1["<b>Stage 1 · parse_targets</b><br/>normalise scope · parse policy text<br/>classify automation · extract rate limit"]
    P1 --> G{"Fail-closed policy gate<br/>allowed · restricted · unknown · forbidden"}
    G -->|allowed| R1["<b>Stage 2 · recon</b><br/>subfinder + httpx<br/>policy rate limit enforced"]
    G -->|restricted / unknown| R2["<b>Stage 2 · recon</b><br/>probe mode<br/>active checks dry-run only"]
    G -->|forbidden| R3["Passive discovery only<br/>no requests to the target"]
    R1 --> RK
    R2 --> RK
    R3 --> RK
    RK["<b>Stage 3 · rank_targets</b><br/>heuristic score<br/>+ optional AI triage (critic gate, FP filter)"]
    RK --> Q[("Ranked queue<br/>run/out/potential_report.md")]
    Q --> M["<b>Stage 4 · diff_monitor</b><br/>compare with last snapshot"]
    M --> N["changes.md<br/>+ optional Telegram alert"]
    Q --> DD["Deep-dive modules<br/>JS · sourcemaps · cloud · mobile · IaC · Postman"]
    DD --> Q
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

The safety model is the interesting part of this project. In short:

* **Policy gate before action.** `common.check_action_policy()` decides if an action
  is allowed. `forbidden` programs are blocked for every active action.
* **Scope check before the first request.** A host must match the program scope and
  must not match an out-of-scope entry.
* **No private-network probing.** Private, loopback, link-local, CGNAT and reserved
  addresses are blocked.
* **Policy rate limits win.** A program limit lowers the scanner rate. A global
  config value cannot raise it.
* **Discovery, not exploitation.** The pipeline collects evidence and never submits.

The full reasoning, the failure modes it defends against, and the trade-offs are in
[`docs/policy-first-design.md`](docs/policy-first-design.md).

---

## Tech stack & requirements

* **Python 3.10+** (CI tests 3.10–3.13 on Ubuntu, Windows and macOS), standard
  library plus:
  * `requests` — HTTP client
  * `pydantic` — typed AI handoff schemas
  * `urllib3` — transport tuning
  * `curl_cffi` — browser TLS fingerprint impersonation for the optional OPSEC mode
* **External tools on `PATH`** for a live recon run:
  * `subfinder` — subdomain discovery
  * `httpx` — HTTP probing
* **Optional:** an OpenAI-compatible LLM endpoint for AI triage. Without it, the
  pipeline runs on heuristics only.
* **Optional:** a compiled **ArchHunter** runtime for the Go DFD bridge. ArchHunter
  is a separate project and is **not** part of this repository.

---

## Quick start

### 1. Install

```bash
git clone https://github.com/3bkader-gpt/archrecon.git
cd archrecon

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Try it offline (no keys, no tools, no network)

```bash
python3 scripts/run_demo.py
```

This runs stages 1, 3 and 4 on the synthetic data in `examples/`. It writes
`run/out/potential_report.md` and `run/out/changes.md`. Read those two files. They
show the ranked queue and the change report.

On Windows, use `python` in place of `python3`.

### 3. Run it on live scope

You need HackerOne API credentials for the collector. Add them to `.env`:

```bash
cp .env.example .env             # Windows PowerShell: Copy-Item .env.example .env
# then set H1_USERNAME and H1_TOKEN in .env
```

Then run the stages in order:

```bash
python3 sources/h1_client.py                    # or any other source in sources/
python3 pipeline/parse_targets.py               # stage 1: scope + policy
python3 pipeline/recon.py --handle example-bank # stage 2: needs subfinder + httpx
python3 pipeline/rank_targets.py                # stage 3: ranked queue
python3 pipeline/diff_monitor.py --notify       # stage 4: changes + alert
```

`recon.py` stops with a clear message if `subfinder` or `httpx` is missing. Install
both before stage 2. Stage 3 and stage 4 also run on signals you already have.

Run one deep-dive module on the top hosts:

```bash
python3 deepdive/deepdive.py --sourcemaps --top 25
python3 deepdive/deepdive.py --cloud --programs example-bank
```

Run the full test suite:

```bash
python3 tests/run_all.py
```

The nightly scripts (`scripts/run_nightly.sh`, `scripts/overnight.sh`,
`scripts/hot_watch.sh`) wrap the same stages for a cron job. They are bash scripts
for a Linux host with the tools above and a populated `.env`.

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
├── examples/              synthetic programs and signals for the offline demo
├── docs/                  design notes
├── config/                config.json, example auth sessions, wordlists
├── scripts/               demo runner, nightly, overnight and deploy helpers
├── tests/                 17-phase unittest suite
└── ai_hunting_pack/repos/SecretSieve/   vendored third-party secret scanner (MIT)
```

`run/`, `data/`, `accounts/` and all `.env` files are git-ignored. They hold target
data and secrets and are never part of this repository.

---

## Known limitations

* **Stage 2 needs Go tools.** `recon.py` requires `subfinder` and `httpx` on `PATH`.
  The demo skips stage 2 and uses saved signals, so you can try the rest first.
* **No packaged CLI.** There is no PyPI package and no `archrecon` command. You run
  the stage scripts from the repository root.
* **Linux-first automation.** The nightly and watch scripts are bash and expect a
  Linux host. On Windows, run the stages by hand or use WSL.
* **Heuristics by default.** AI triage is optional. Without an endpoint the ranking
  is keyword and signal based, which is fast but shallow.
* **Local, single-user state.** State lives in SQLite and JSON files under `run/`.
  There is no server mode, no multi-tenant support and no web UI.
* **ArchHunter bridge is inert.** `pipeline/arch_dfd.py` needs a sibling ArchHunter
  checkout or a compiled runtime. Neither is included here.
* **Leads, not findings.** No stage confirms a vulnerability, and nothing is ever
  submitted to a program automatically.
* **Scope data ages.** Program scope and policy text change. Re-run stage 1 before
  you trust a queue from an older snapshot.

---

## Third-party attribution

* **SecretSieve** — vendored under `ai_hunting_pack/repos/SecretSieve/` (MIT,
  Copyright © 3rabDev, https://3rabdev.online). It keeps its own `LICENSE` file.
  See [`NOTICE`](NOTICE) for details.

---

## Scope of this repository

* **ArchRecon** (this repository) is the Python pipeline described above.
* **ArchHunter** is a separate Go project: the DFD and trust-boundary hypothesis
  engine plus its skill library. It is *not* included here. The bridge in
  `pipeline/arch_dfd.py` finds a sibling `ArchHunter` checkout or a compiled
  `bin/archhunter-runtime` and does nothing when neither exists.
* **SecretSieve** is vendored third-party code and keeps its own license.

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

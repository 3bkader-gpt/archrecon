# Example data

Everything here is synthetic. The domains use the reserved `example` TLD, and the
program names are invented. No real program, target or person is represented.

| File | What it is |
|---|---|
| `programs.example.json` | Three program records in the shape `sources/h1_client.py` produces. One program per automation policy: `allowed`, `restricted`, `forbidden`. |
| `signals/*/signals.jsonl` | Saved recon signals, in the shape `pipeline/recon.py` writes after an httpx probe. One folder per program handle. |

## Run the demo

From the repository root:

```bash
python3 scripts/run_demo.py
```

The script does four things:

1. Runs stage 1 on `programs.example.json`.
2. Copies `signals/*/signals.jsonl` into `run/recon/`. This replaces stage 2, so no
   network request is made.
3. Runs stage 3 and writes `run/out/potential_report.md`.
4. Runs stage 4 twice: once to save a baseline, once more after adding one new host,
   so you can see `run/out/changes.md`.

You do not need API keys, `subfinder`, `httpx` or network access.

## Run stage 1 alone

```bash
python3 pipeline/parse_targets.py --programs examples/programs.example.json --no-cross-platform
```

This prints the policy classification for each program. It is the cheapest way to
see how the policy gate reads prose.

## Make your own sample

Copy a record from `programs.example.json`, change `handle`, and change the
`policy` text. Watch how `automation_policy` and `recon_mode` change in the output.

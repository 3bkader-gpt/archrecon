# The policy-first, fail-closed design

This note explains the one idea that shapes ArchRecon: **the program's rules are
input data, not comments.** The pipeline reads them, stores them, and checks them
before every action.

It is short on purpose. Read it before you change `common.check_action_policy()`,
`pipeline/parse_targets.py`, or anything that sends a request.

---

## 1. The problem

A bug bounty program publishes a scope list and a set of rules. The rules answer
three questions:

1. **What may I touch?** Hosts, wildcards, mobile apps, source code, and what is
   explicitly out of scope.
2. **May a machine touch it?** Some programs welcome automated scanning. Some allow
   it only at a low rate. Some forbid it. Some say nothing.
3. **How fast and how hard?** A stated requests-per-second number, or a warning
   about load.

A human reads the policy and slows down. A script does not. Most recon accidents
come from a script that treated "unknown" as "allowed" and "forbidden" as a note in
a README. The cost is a ban, a duplicate flood, or damage to a live service.

## 2. The rule

> When the policy is unclear, do less, not more.

Every decision path has three outcomes: **allowed**, **reduced**, or **blocked**.
There is no "probably fine" branch.

| Policy state | Meaning | Active probing | Active fuzzing |
|---|---|---|---|
| `allowed` | Policy text says automated scanning is permitted | yes | yes, at the policy rate |
| `restricted` | Policy text allows tooling with a limit or a caution | probe only, dry-run active checks | blocked unless a human opts in |
| `unknown` | Policy text is silent or ambiguous | probe only, dry-run active checks | blocked |
| `forbidden` | Policy text bans automated scanners | blocked | blocked |

Two environment variables are the only way past the gate, and both are deliberate
and documented:

* `ARCHRECON_ALLOW_PROBE_FUZZ=1` — allow light active checks on `restricted` and
  `unknown` programs.
* `FORBIDDEN_POLICY_ALLOWED_HANDLES` — per-handle exception list for programs where
  the researcher has written permission that the public text does not show.

Both are set by a human, per run. Neither is a default.

## 3. Where the checks live

The gate has one entry point: `common.check_action_policy(action, prog=...)`.
Callers never decide for themselves. Each action name maps to a level:

| Action | Level | Blocked for |
|---|---|---|
| `passive` | metadata only | nothing — DNS and certificate data never touch the target |
| `httpx_probe`, `deepdive_read` | light | `forbidden` and passive-only programs |
| `active_fuzz` | active | everything except `allowed` + `full` mode |

Before a request leaves the machine, three more checks run:

1. **Scope.** The host must match an in-scope entry and must not match an
   out-of-scope entry. An exact in-scope host beats a broad wildcard exclusion.
2. **Network class.** Private, loopback, link-local, CGNAT and reserved addresses
   are refused, including when a public name resolves to one. This stops a target
   from turning the scanner into a probe of your own network.
3. **Rate.** The policy limit, when present, is a ceiling. Config can lower the
   rate, never raise it.

## 4. What this costs

Fail-closed design is slower and less complete. That is the trade.

* Some programs that would allow scanning get probe-only treatment, because the
  policy text is vague. The queue is smaller.
* A researcher with written permission must set an override by hand.
* Policy parsing is regex over prose. It will miss unusual wording, and it errs
  toward `unknown` when it does. That is the intended direction of error.
* Stage 1 output must be re-read when a program changes its rules. The scope
  watcher reports changes; it cannot grant permission.

## 5. What it does not do

This design limits *your* tooling. It does not make a target safe, does not confirm
vulnerabilities, and does not submit reports. Every lead still needs a human, a
reproduction, and a report that follows the program's rules.

## 6. Rules for contributors

If you add an action that sends a request:

1. Give it a name and a level in `check_action_policy()`.
2. Call the gate before the request, not after.
3. Default to blocked for `restricted`, `unknown` and `forbidden`.
4. Add a test that proves the blocked case stays blocked.

If you cannot show the blocked path in a test, the action is not ready.

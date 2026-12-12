# Security policy

This policy covers **bugs in ArchRecon itself** — the code in this repository.

It does not cover bugs in targets you test with ArchRecon. Report those to the
program that owns the target, under that program's rules.

## Supported versions

| Version | Supported |
|---|---|
| 1.x | Yes |
| Older commits | No — use the latest release |

## Report a vulnerability

Do **not** open a public issue for a security problem.

Use GitHub private reporting:
<https://github.com/3bkader-gpt/archrecon/security/advisories/new>

Include:

* The version or commit you tested.
* Your operating system and Python version.
* The steps to reproduce.
* What an attacker could do with the bug.
* Any patch idea you have.

If you cannot use GitHub private reporting, open a normal issue that says only
"security report — please contact me" and no details. I will reply with a private
channel.

## What to expect

* I aim to reply within 7 days.
* I will confirm the problem, agree on a fix window with you, and credit you in the
  advisory unless you ask me not to.
* This is a volunteer project. Please allow reasonable time before you disclose.

## In scope for a report

* A path that sends a request to a host outside the parsed scope.
* A path that sends a request to a private, loopback or reserved address.
* A path that ignores a policy rate limit or a `forbidden` policy.
* A way to make the pipeline submit or publish something automatically.
* Secret leakage into logs, reports, SQLite files or Telegram alerts.
* Prompt injection that makes the AI layer act outside its gate.
* Credential or key exposure from `.env`, `config/` or the key pool.

## Out of scope

* Findings on third-party bug bounty targets.
* Rate-limit or block messages from a target you tested.
* Missing hardening on a machine that is already compromised.
* Social engineering, spam or physical attacks.
* Reports produced by an automated scanner with no manual verification.

## Safe harbour

I will not take legal action against you for research on this repository that
follows this policy, stays on your own systems, and does not harm other users. I
may make an exception for clear bad faith: data destruction, service disruption, or
privacy violations.

## Operator guidance

ArchRecon sends real requests. Before you run it:

* Read `docs/policy-first-design.md`.
* Set only the API keys you need, in `.env`, never in a commit.
* Keep `run/`, `data/` and `.env` out of version control. They are git-ignored.
* Use a test account for authenticated checks, and one you own.

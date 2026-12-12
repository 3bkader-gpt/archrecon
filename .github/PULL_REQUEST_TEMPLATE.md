## What this changes

One or two sentences. Link the issue if there is one.

## Why

The problem this solves, or the reason for the change.

## Checklist

- [ ] `python3 tests/run_all.py` passes locally.
- [ ] `ruff check .` passes.
- [ ] I read `docs/policy-first-design.md`.
- [ ] If this sends a new kind of request: I added an action level to
      `common.check_action_policy()` and a test for the blocked case.
- [ ] No API keys, tokens, cookies, private hostnames or real target names are in
      the diff.
- [ ] I updated the README or the design note if behaviour changed.

## Safety note

Describe any effect on scope checks, rate limits, or the policy gate. Write "none"
if there is none.

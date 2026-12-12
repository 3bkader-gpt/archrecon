---
name: Feature request
about: Suggest a change or a new capability
title: "[feature] "
labels: enhancement
assignees: ""
---

## Problem

What problem does this solve for you? Describe the situation, not only the solution.

## Proposed change

What should ArchRecon do differently?

## Scope and safety

Most changes here touch the policy gate. Answer these:

- Does the change send a new kind of request to a target? If yes, which action name
  and level should it get in `common.check_action_policy()`?
- How should it behave for `restricted`, `unknown` and `forbidden` programs?
- Does it need a new config key? Which default?

## Alternatives

What else did you consider, and why is this better?

## Extra context

Links, examples or sketches that help.

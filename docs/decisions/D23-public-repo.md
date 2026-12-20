# D23 The repository is public; publishing waits for a reviewer; `main` is protected by a ruleset.

Date: 2026-12-20

## Context
Lukas, 2026-12-20: "make the repo publicly accessible" and "then we can also properly setup the main branch restriction". On GitHub's free plan a private repository could not have a required reviewer on the `pypi` environment, so any tag push would have published (see the README, "Releasing").

## Decision
- The repository is public. Before the switch, its history was checked: no secrets or key files, and commit addresses are GitHub noreply addresses.
- The `pypi` environment requires Lukas (`schulluk`) as reviewer, self-review allowed, as in ebicsclient. It still deploys only from `v*` tags.
- Ruleset `main` on the default branch, with no bypass: changes only through pull requests (squash or merge commit), the six CI jobs must pass (`lint`, `build`, four `test` rows), no force pushes, no deletion.
- No required approving review: pull requests are opened from Lukas's own account, which cannot approve its own pull requests, so every merge would be blocked.
- The branch need not be up to date with `main` before merging; CI on the pull request is enough for a project this size.

## Revisit
If other people get push access, require an approving review. When the CI matrix changes, update the ruleset's check names, or merges wait for a check that no longer runs.

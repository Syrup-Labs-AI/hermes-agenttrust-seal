# Market ready: hermes-agenttrust-seal

Branch: `market/ready-2027-01-01`
Checked: 2027-01-01, America/New_York
Visibility now: already public. Pushing this branch makes the branch readable. It does not change repository visibility.

## Proof of the install

Working clone: `the working clone`

| Command | Result |
| --- | --- |
| `python3 selftest.py` | exit 0. `SELFTEST PASS (8/8 + wiring)` |
| `python3 core.py seal /tmp/seal-demo/handoff.md --author demo` | exit 0 |
| `python3 core.py verify` on the unchanged file | exit 0. `SEAL HOLDS` |
| `python3 core.py verify` after an edit | exit 1. `SEAL BROKEN` |

Saved output: `docs/demo-terminal.txt`

## What is still weak

- `python3 -m unittest discover` runs 0 tests and exits 5. The real check is `selftest.py`.
- `hermes plugins validate .` previously warned that `provides_hooks` declares `pre_tool_call` but `register()` did not register them. That warning was not re-checked on the final branch.
- The guard has not been run inside a live Hermes session by the automated tests.
- gitleaks is not installed. The scan used `git grep` only.
- This repository is already public. A pushed branch is visible to anyone who can see the repository.

## The one click

Open https://github.com/Syrup-Labs-AI/hermes-agenttrust-seal/tree/market/ready-2027-01-01 and review the branch. The free kit is already public, so this branch is readable. Merging is the owner's click. This branch does not merge and does not change visibility.

## Fresh clone of the pushed branch

A fresh clone of `market/ready-2027-01-01` was made after the first push. `python3 selftest.py` exited 0 and printed `SELFTEST PASS`.

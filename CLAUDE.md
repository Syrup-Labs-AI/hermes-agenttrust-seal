# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Estate-wide rules are `AGENTS.md` in the `xxOS` repository and apply unchanged (no em dashes or `--` in prose, never report something working that you did not run). Commits carry a one-line `Seat: <id>, Machine: <host>, At: <iso>` trailer; an AI identity as co-author is refused.

## What this is

A Hermes plugin (MIT, v0.3.0, requires Hermes >= 0.22.2) that seals a file (sha256, size, author, UTC time, git commit) into `<file>.seal.json` and verifies it later, so one agent can prove a handoff was not changed. Pure standard library. Local only: no network, no stored credentials, no background work. Verify never says "fine" by default.

## Commands

```sh
python3 selftest.py              # 8 checks plus wiring; prints one SELFTEST PASS line or SELFTEST FAIL and exits 1
python3 test_commit_field.py     # CI runs these two as separate steps
python3 test_bad_sha_field.py
python3 core.py seal <file> [--author NAME] [--host] [--sign KEY]
python3 core.py verify <file> [--signers FILE]
AGENTTRUST_SEAL_REQUIRE_SSH=1 python3 selftest.py   # fail, not skip, when ssh-keygen is absent
```

There is no linter or build. Measured in a Linux container: `selftest.py` passes; the interop check is skipped because the sibling shell tool `baton-seal` is absent. There is no single-test runner: each file is one script. CI (`.github/workflows/test.yml`) runs them on ubuntu, windows and macos across Python 3.10 to 3.13, plus `hermes plugins validate` against Hermes v0.22.2, v0.22.7 and v0.23.1 (each checked out at its tag and installed with uv; not run from a cloud container).

## Architecture

- `core.py` is the whole seal and verify logic, with no Hermes imports and a CLI. Exit codes are the contract: 0 SEAL HOLDS, 1 SEAL BROKEN, 2 refused (no file, no seal, unreadable seal, or a signature that could not be checked), 3 SEAL FORGED. Callers act on the code, so do not renumber it.
- `__init__.py` is the Hermes wiring: `register()` adds the `/agenttrust-seal` slash command and the `agenttrust_seal` tool, and, only when `AGENTTRUST_SEAL_GUARD` is set at Hermes start, a `pre_tool_call` hook that blocks `read_file` on a file whose seal is BROKEN or FORGED (optional `AGENTTRUST_SEAL_SIGNERS` names an allowed-signers file). `plugin.yaml` declares the tool and hook; keep it in step with what `register()` does. `commands/agenttrust-seal.md` and `skills/agenttrust-seal/SKILL.md` and `.claude-plugin/` expose the same CLI to Claude Code.
- The seal format deliberately matches the companion shell tool `baton-seal`, and older seals that always carried a `host` field must still verify. Do not change field names without checking both.

## Rules that are easy to break

- Signing uses the machine's `ssh-keygen`. The module never creates a key, never opens a key file and never reads a key from the environment: it passes the path to `ssh-keygen`. The tool can verify a signature but cannot make one; only the CLI and slash command sign. Keep it that way.
- The signature covers the whole seal record (namespace `agenttrust-seal`, file name, sha256, size, author, time, commit, host if present), so a signed seal cannot be edited or moved to another file. Changing which fields are covered breaks existing signatures.
- Hostname is recorded only with `--host` or `include_host: true`. Any key used in tests is a throwaway made in the test's temp folder.
- `selftest.py` loads the plugin by file path as a module (`baton_plugin`), so tests do not need Hermes installed.

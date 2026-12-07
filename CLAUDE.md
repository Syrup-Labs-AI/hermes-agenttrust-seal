# AgentTrust Seal

A Hermes plugin that proves a handoff was not changed. One agent seals a file; the next
verifies the seal before trusting it. One changed byte breaks the seal, a missing seal is
refused, and it never says "fine" by default. Written 2026-12-01 after a measurement found
this repository carried no CLAUDE.md. Rules only; facts live in the files they name.

## 1. Read the estate rules first

The estate-wide rules are `AGENTS.md` in the `xxOS` repository, canonical for every agent
(`xxOS/CLAUDE.md` only imports it). By its current section numbers: section 0, finish one thing;
section 1, never report something configured that you did not run, and unreachable is not
absent; section 6, the six stops (money, sending or publishing outside the estate, permanent
deletes, keys, new accounts, DNS) are asked first as a multiple-choice question, and everything
else is done, then told; section 11, never an em dash or `--` in prose, and the commit trailer.
Sections 2 (say which machine you are on) and 3 (never type a count a command can produce) are
parked in `xxOS/docs/reference/RULES-UNENFORCED-2026-11-15.md` and still apply here unchanged.

## 2. The product is a refusal, so the refusal is what gets tested

This repository exists to say no. Every change runs the selftest and the refusal tests, and
a change that makes the seal easier to pass is a defect even when every test is green:

```bash
python3 selftest.py
python3 -m pytest test_bad_sha_field.py test_commit_field.py
```

`test_bad_sha_field.py` and `test_commit_field.py` are named after the two ways a seal was
once accepted when it should not have been. Never delete or loosen one to make a change pass.
A new way to forge a seal gets its own `test_<thing>_field.py` in the same commit that closes it.

## 3. Prove it fails before you trust that it passes

A verifier that cannot fail is worse than no verifier, because it tells every downstream
agent the handoff is sound. Before reporting that a check works, break the input on purpose,
watch the check refuse, restore it, and watch it pass. Say in the report that you did both.
A green run on its own is not evidence.

## 4. Never seal with anything but the real bytes

The seal is only worth what it hashes. Never hash a path, a cached copy, a summary, a
truncated read or a value typed from memory. Read the file and hash what you read.

## 5. It is a plugin twice over

`plugin.yaml` and `core.py` make it a Hermes plugin; `commands/agenttrust-seal.md` and
`skills/agenttrust-seal/` install it into Claude Code, with its own marketplace, as of
commit "feat: install the seal in Claude Code as a plugin and its own marketplace"
(2026-11-23). A change to what the seal does updates BOTH surfaces in the same commit, or
one of them starts lying about the other.

Claude Code caches plugins under `~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/`,
keyed by VERSION. Measured 2026-12-01 across the xxOS mods: code newer than its own version
number never reaches a machine that already cached it. If you change behaviour here, bump the
version in `plugin.yaml` in the same commit.

## 6. Conventions

Conventional Commits. Every agent commit carries the trailer `Seat: <id>, Machine: <host>, At: <iso>`
on one line (xxOS AGENTS.md section 11, RULINGS 2026-11-17); an AI identity as co-author
(`noreply@anthropic.com`, `[bot]`) is refused. Never push to `main` directly.

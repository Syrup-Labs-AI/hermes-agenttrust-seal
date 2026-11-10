# Baton

A Hermes plugin that proves a handoff was not changed.

One agent finishes a file and seals it. The next agent verifies the seal before trusting the file. If one byte changed, the seal breaks. If there is no seal, verify refuses. It never says "fine" by default.

## What it adds

- Slash command: `/baton seal <file> [author]` and `/baton verify <file>`
- Tool: `baton` (action `seal` or `verify`, plus `path`, optional `author`), so an agent can call it by itself

A seal is a small file next to the original: `<file>.seal.json`. It holds the sha256, size, author, UTC time and git commit if any. The host name is not recorded unless you ask for it. The format matches the shell tool `baton-seal`, so either one can verify the other's seals.

Results:

| Verify says | Meaning | Code |
|---|---|---|
| SEAL HOLDS | File is unchanged since sealing | 0 |
| SEAL BROKEN | File changed after sealing | 1 |
| NO SEAL / REFUSED | No seal, no file, or unreadable seal | 2 |

Local only. No network, no keys, no background work.

## Check it first (no install)

Where: a terminal on the machine with this folder.

```bash
python baton/selftest.py
```

You should see one line starting `SELFTEST PASS`. Any `SELFTEST FAIL` line means stop.

```bash
hermes plugins validate baton
```

You should see `Validation passed.`

## Receipts: tamper-evident receipts for every tool call

The plugin registers a `post_tool_call` hook. Each tool call appends one line to a local log, `receipts-<time>-<pid>.jsonl` (in the Hermes plugin data directory, or `~/.baton/`, or the path in `BATON_RECEIPT_LOG`). A receipt holds the tool name, sha256 of the arguments, sha256 of the result, UTC time, the previous receipt's hash, and its own hash. The hash is HMAC-SHA256 under a random key made when the plugin loads.

- `/baton chain` or tool action `chain`: recompute every hash and compare with the in-memory anchor. `CHAIN HOLDS` or `CHAIN BROKEN`.
- `/baton did <tool> [args_sha256]` or tool action `did_happen`: did this tool call happen, yes or no. Yes only if the chain verifies and a matching receipt exists. A broken or missing log answers no.
- A broken chain is never extended and never heals: after a break, new receipts are refused.

Threat model, plainly. The key and the anchor (newest hash and receipt count) live only in the memory of the Hermes process. They are never written to disk, logged, or returned by a tool, and a caller cannot supply its own head. So the log detects edits, deletions, reordering, insertions, truncation, deletion of the file, and a wholesale rewrite with recomputed hashes, by anything that cannot read that process's memory. It does NOT protect against a compromised Hermes host process, or anything that can read its memory. It is tamper-evident, not tamper-proof. It proves what Hermes reported to this plugin, not that a tool did what it claimed. Cost of keeping the key in memory only: a restart starts a new chain in a new file, and the plugin cannot verify earlier files.

Disclosure: it writes only that local file (mode 0600 where the OS supports it). No network, no credentials, no background process.

Paths with spaces: quote them in the slash command, for example `/baton verify "C:\My Files\handoff.md"`.

## Install

Where: a terminal on the machine that runs Hermes. When: after the check above passes. This changes your live Hermes, so do it on purpose.

1. Copy the folder in:
   ```bash
   cp -r baton ~/.hermes/plugins/baton
   ```
2. Turn it on (plugins are off until you opt in):
   ```bash
   hermes plugins enable baton
   ```
3. Restart Hermes so it loads the plugin. For the gateway or dashboard, relaunch that process.
4. In a Hermes chat, type `/baton` and you should see the usage line.

## Use it

```
/baton seal handoff.md alan
/baton verify handoff.md
```

Then edit `handoff.md` and run verify again. It says `SEAL BROKEN`.

## Remove

```bash
hermes plugins disable baton
rm -r ~/.hermes/plugins/baton
```

## Files

- `plugin.yaml` manifest (declares the `baton` tool and the `post_tool_call` hook)
- `__init__.py` registers the tool and the slash command
- `core.py` seal and verify logic, standard library only
- `receipts.py` the receipt chain: append, verify, did_happen
- `selftest.py` proves hold, tamper caught, missing seal refused

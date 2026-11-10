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

## Receipts: tamper-evident receipts, a receipt for every tool call

The plugin registers a `post_tool_call` hook. Each tool call appends one line to `receipts.jsonl`. A receipt holds the tool name, sha256 of the arguments, sha256 of the result, UTC time, the previous receipt's hash, and its own hash. The hash is HMAC-SHA256 under a random 32-byte key that the plugin creates on first run.

Where it lives: one folder, `~/.hermes/baton/` (or `$HERMES_HOME/baton/`, or the folder in `BATON_HOME`). It holds `receipts.jsonl` (the log), `receipts.key` (the key, mode 0600 where the OS enforces it, outside the plugin folder and any repo, never copied into a seal, receipt or tool result, never printed) and `receipts.anchor` (newest hash and count, itself MAC'd with the key). On Windows the 0600 mode is not enforced by the OS; rely on the folder being inside your user profile.

- `/baton chain` or tool action `chain`: recompute every hash and compare with the anchor. `CHAIN HOLDS` or `CHAIN BROKEN`. Nobody can pass in a head to compare against.
- `/baton did <tool> [args_sha256]` or tool action `did_happen`: did this tool call happen, yes or no. Yes only if the chain verifies and a matching receipt exists. A broken or missing log answers no.
- A broken chain is never extended and never heals.

Tamper-evident, not tamper-proof. It stops an edit to the log after the fact by anything that cannot read the key file (including a full rewrite with recomputed hashes, deleted, truncated, inserted or reordered receipts), and accidental change. It does NOT stop a process running as the same user that can read the key file, which includes an agent with shell access on that account; such a process can forge a chain, or roll the log and anchor back together. It proves what Hermes reported to this plugin, not that a tool did what it claimed. Upgrade path (not built): keep the key under a separate user, or in a hardware key store.

Disclosure: it writes only inside that folder. No network, no external credentials, no background process. The key is local state that this plugin generates; it is not a credential for any service.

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

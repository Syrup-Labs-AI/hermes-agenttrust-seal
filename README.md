# Baton

A Hermes plugin that detects when a handed-off file has changed, and keeps tamper-evident receipts of tool calls.

One agent finishes a file and seals it. The next agent verifies the seal before trusting the file. If one byte changed, the seal breaks. If there is no seal, verify refuses. It never says "fine" by default.

What a seal is, and is not: it records the file's sha256 in a small portable file next to it. It detects accidental change, and edits by anything that does not also rewrite the seal. It is NOT proof against a deliberate rewrite of both the file and its seal: the seal is unkeyed on purpose, so that it can be verified on another machine, which also means anyone who can write both can forge both. For tamper evidence that needs a secret, see the receipts below.

## What it adds

- Slash command: `/baton seal <file> [author]`, `/baton verify <file>`, `/baton chain`, `/baton did <tool> [args_sha256]`
- Tool: `baton` (action `seal`, `verify`, `chain` or `did_happen`), so an agent can call it by itself
- Hook: `post_tool_call`, which writes a tamper-evident receipt for every tool call (see Receipts below)

A seal is a small file next to the original: `<file>.seal.json`. It holds the sha256, size, author, UTC time and git commit if any. The host name is not recorded unless you ask for it. The seal is a plain JSON file, easy to verify with any sha256 tool.

Results:

| Verify says | Meaning | Code |
|---|---|---|
| SEAL HOLDS | File still matches its seal | 0 |
| SEAL BROKEN | File no longer matches its seal | 1 |
| NO SEAL / REFUSED | No seal, no file, or unreadable seal | 2 |

Local only. No network, no external credentials, no background work. The only secret is a random key the plugin generates for itself (see Receipts).

## Check it first (no install)

Where: a terminal, in the folder you cloned (the one that contains `plugin.yaml`).

(On Windows, use `python` instead of `python3`.)

```bash
python3 selftest.py
```

You should see one line starting `SELFTEST PASS`. Any `SELFTEST FAIL` line means stop.

```bash
hermes plugins validate .
```

You should see `Validation passed.`

## Receipts: tamper-evident receipts, a receipt for every tool call

The plugin registers a `post_tool_call` hook. Each tool call appends one line to `receipts.jsonl`. A receipt holds the tool name, sha256 of the arguments, sha256 of the result, UTC time, a `touches_baton_home` flag, the previous receipt's hash, and its own hash. The hash is HMAC-SHA256 under a random 32-byte key that the plugin creates on first run.

Where it lives: one folder, `~/.hermes/baton/` (on Windows `%HERMES_HOME%\baton`, default `%USERPROFILE%\.hermes\baton`; or the folder in `BATON_HOME`). It holds `receipts.jsonl` (the log), `receipts.key` (the key, mode 0600 where the OS enforces it, outside the plugin folder and any repo, never copied into a receipt or tool result, never printed), `receipts.anchor` (newest hash and count, itself MAC'd with the key) and `receipts.lock`. On Windows the 0600 mode is not enforced by the OS; rely on the folder being inside your user profile.

- `/baton chain` or tool action `chain`: recompute every hash and compare with the anchor (one read of the log; `did_happen` searches those same verified records). `CHAIN HOLDS` or `CHAIN BROKEN`. Nobody can pass in a head to compare against.
- `/baton did <tool> [args_sha256]` or tool action `did_happen`: did this tool call happen, yes or no. Yes only if the chain verifies and a matching receipt exists. A broken or missing log answers no.
- A broken chain is never extended, and new receipts are refused (the hook then counts them as not written; `chain` reports that count). Two Hermes processes may share the folder: an OS lock serializes them, the key is created under that lock, and a Windows lock wait gives up after 30 seconds (that receipt is then not written and is counted). A torn last line from a crash mid-write is recovered when the anchor announced it. Every tool call re-verifies the whole log, so very long logs make each call slower (about 10 ms more per 1000 receipts measured); rotate by moving the folder aside.

Tamper-evident, not tamper-proof. An agent with shell access on the same account can read the key, so this protects against after-the-fact edits by anything without key access, and is NOT a defense against the agent itself.

It stops: an edit to the log after the fact by anything that cannot read the key file (a rewrite with recomputed plain hashes, truncated, inserted or reordered receipts, a deleted log file while the anchor is kept) and accidental change. If the key is missing or damaged at startup while state exists, it fails closed: it reports BROKEN and refuses new receipts until an operator moves the `baton` folder aside on purpose and restarts. It does NOT stop a process running as the same user that can read the key file: that process can forge a valid chain and a valid anchor.

The `touches_baton_home` flag is a conservative, best-effort classifier with three values. `true`: the arguments name the Baton folder (after expanding `~`, `$HOME`, `$HERMES_HOME`, `$BATON_HOME`, folding backslashes, joining relative paths with the current directory and normalizing `.` and `..`). `false`: every string in the arguments is provably not a path (no slash, backslash, leading dot, tilde, `$`, `%` or glob character, no drive prefix, no hint word such as "baton"), nothing was cut off, and the tool is not shell-like. `"unknown"`: everything else, including every shell-like tool, every path-like argument that did not match, network and device paths, and arguments too large or deeply nested to scan. So `false` means "no path-like or expansion token was present", not "the call did not touch the folder". The check is purely lexical: argument strings are never handed to the filesystem (no realpath, no stat), so a network path in a tool argument cannot make the plugin touch the network. Symlinks are resolved only for the Baton folder itself. It is a hint, never a guarantee.

The key also has a fingerprint pin kept beside the Baton folder (`.baton.keypin` next to it). If the key file is swapped and the pin is left behind, the chain reports BROKEN. A process running as the same user can rewrite both, so this is a second tripwire, not a defense against the agent itself.

Residual risks: rolling the log and the anchor back together to an older consistent pair (and replaying a pre-promote anchor) is caught only by a process that already saw the newer count, not by a freshly started one; deleting the log and the anchor together while keeping the key looks like a fresh install; hashes of arguments and results are unsalted sha256, so low-entropy arguments are guessable from the log; the log proves what Hermes reported to this plugin, not that a tool did what it claimed. Upgrade path (not built): keep the key and a monotonic counter under a separate OS user or in a hardware key store.

Disclosure: the receipt log, anchor, lock and key are written only inside the Baton folder. The seal feature separately writes `<file>.seal.json` beside whatever file you ask it to seal, and runs `git rev-parse` (no shell) to record a commit. No network, no external credentials, no background process. The key is local state that this plugin generates; it is not a credential for any service.

Paths with spaces: quote them in the slash command, for example `/baton verify "C:\My Files\handoff.md"`.

## Install

Where: a terminal on the machine that runs Hermes. When: after the check above passes. This changes your live Hermes, so do it on purpose.

1. Copy the plugin files in (run this from the cloned folder).

   macOS or Linux:
   ```bash
   mkdir -p ~/.hermes/plugins/baton
   cp __init__.py core.py receipts.py plugin.yaml ~/.hermes/plugins/baton/
   ```
   Windows PowerShell:
   ```powershell
   New-Item -ItemType Directory -Force "$HOME\.hermes\plugins\baton"
   Copy-Item __init__.py, core.py, receipts.py, plugin.yaml "$HOME\.hermes\plugins\baton\"
   ```
2. Turn it on (plugins are off until you opt in):
   ```bash
   hermes plugins enable baton
   ```
3. Restart Hermes so it loads the plugin. For the gateway or dashboard, relaunch that process.
4. In a Hermes chat, type `/baton` and you should see the usage line.

## First run

Right after install `/baton chain` answers `NO LOG: no receipts yet, make one tool call`. That is correct, not a failure: a receipt is written after each tool call, so ask the agent to do anything that uses a tool, then run `/baton chain` again and it should say `CHAIN HOLDS`.

Plugins are off until you opt in. After copying the files, run `hermes plugins enable baton` and start a new session (checked on Hermes 0.22.2: `hermes plugins list` shows `not enabled` until you do, and `hermes tools list` then shows `baton` enabled). That is what lets the agent call the `baton` tool by itself, for example "check the baton chain"; the slash command works either way. I have not tested the natural-language path in a live session yet.

## Use it

```
/baton seal handoff.md agent-a
/baton verify handoff.md
```

Then edit `handoff.md` and run verify again. It says `SEAL BROKEN`.

Sealing a file that already has a seal is refused, so nothing can quietly re-seal an edited file. A person who means to can type `/baton seal handoff.md agent-a --replace`. The agent tool cannot replace a seal, and a symbolic link as the file or its seal is refused.

## Remove

```bash
hermes plugins disable baton
rm -r ~/.hermes/plugins/baton
```
Windows PowerShell: `Remove-Item -Recurse "$HOME\.hermes\plugins\baton"`

## Files

- `plugin.yaml` manifest (declares the `baton` tool and the `post_tool_call` hook)
- `__init__.py` registers the tool and the slash command
- `core.py` seal and verify logic, standard library only
- `receipts.py` the receipt chain: append, verify, did_happen
- `selftest.py` 24 checks: seal holds, tamper caught, forgery caught, missing seal refused, races, crash recovery
- `TESTING.md` what was tested and by whom

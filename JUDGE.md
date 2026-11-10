# JUDGE: independent re-run of hermes-baton, branch feat/reliability-and-receipts

Judge did not build this. Everything below was re-run in this session. No remote touched, no commit, no edits to other files. The real ~/.hermes was never used (Ledger(home) on temp dirs only). No receipts.key contents were printed.

## Claims table

| # | Claim | Exact command | Observed result | Pass/fail | OS |
|---|---|---|---|---|---|
| 1a | selftest passes | `python selftest.py` (repo dir) | `SELFTEST PASS (13/13)`, rc=0 | PASS | Windows 11 |
| 1b | passes with TEMP/TMP containing a space | `TEMP="<tmp>/judge dir with space" TMP=same python selftest.py` (confirmed `tempfile.gettempdir()` returned the spaced path) | `SELFTEST PASS (13/13)`, rc=0 | PASS | Windows 11 |
| 2a | passes on Linux (as specified) | `wsl -d Ubuntu-24.04 -- bash -c 'cd /mnt/c/.../hermes-baton-wt && PYTHONDONTWRITEBYTECODE=1 python3 selftest.py'` | `SELFTEST PASS (13/13)`, rc=0 | PASS | Ubuntu 24.04 (WSL2), drvfs mount |
| 2b | passes on a native Linux filesystem (extra: the 0600 key-mode check only runs on posix and drvfs may not enforce modes) | copy 6 files to `mktemp -d` in WSL, `df -T` shows ext4, `python3 selftest.py` | `SELFTEST PASS (13/13)`, rc=0 | PASS | Ubuntu 24.04, ext4 |
| 3a | original bug reproduces on main | main's 6 files into a fresh dir, `TEMP="<tmp>/judge dir with space" python selftest.py` | `SELFTEST FAIL: tamper not caught: REFUSED: no such file C:\Users\alank\AppData\Local\Temp\judge` rc=1 (path split at the space) | PASS (bug reproduced) | Windows 11 |
| 3b | main passes when temp has no space (control) | same dir, default TEMP | `SELFTEST PASS (3/3 + wiring)`, rc=0 | PASS (space is the cause) | Windows 11 |
| 3c | branch passes the same spaced-TEMP condition | branch `python selftest.py` with the spaced TEMP | `SELFTEST PASS (13/13)` | PASS | Windows 11 |
| 4a | full log rewrite with plain sha256 is detected | own script, loads receipts.py by path, rewrite all 3 lines with unkeyed sha256 chain, `Ledger.verify()` | `(1, 'CHAIN BROKEN at receipt 1 (edited, forged or reordered)')` | PASS | Windows 11 |
| 4b | one edited byte is detected | flip last hex char of `result_sha256` in receipt 1 | `(1, 'CHAIN BROKEN at receipt 1 ...')` | PASS | Windows 11 |
| 4c | log + anchor both rewritten unkeyed, new Ledger on same home | rewrite log, write anchor with `sha256("anchor|3|head")` as mac, `Ledger(home).verify()` | `(1, 'CHAIN BROKEN: anchor file is unreadable or was edited without the key')` | PASS | Windows 11 |
| 4d | broken ledger refuses append and never heals on restore | delete middle line, verify, `append`, restore file, verify again | verify=1; `append` returned None, file stayed 2 lines; after restore the same instance still `(1, ...)` | PASS for the same instance. See F6: a NEW Ledger over the restored file returns `CHAIN HOLDS` | Windows 11 |
| 4e | did_happen false on tampered log | edit tool name of receipt 2 to send_email, `did_happen("send_email")` | `(False, 'NO (cannot trust the log): CHAIN BROKEN at receipt 2 ...')`; clean control returned YES for a real call and NO for a never-run tool | PASS | Windows 11 |
| 5a | no `/home/` + `hermes` | `git grep -n -E '/home/.{0,3}hermes'`; also `git grep "/home/"` | no matches either way | PASS | Windows 11 |
| 5b | gethostname only under include_host | `git grep -n gethostname` | one hit, `core.py:49`, inside `if include_host:` (default False; selftest asserts host absent by default) | PASS | Windows 11 |
| 5c | no em dash, no " -- " in prose | Python count over `git ls-files` for U+2014, U+2013, " -- " | 0, 0, 0 in every file. Bare `--` only in the README table rule and `"--short"` in core.py:26 (a git flag) | PASS | Windows 11 |
| 5d | "tamper-proof" only as "not tamper-proof" | `git grep -n -i tamper-proof` | README.md:50 and receipts.py:16, both "Tamper-evident, not tamper-proof" | PASS | Windows 11 |
| 5e | "every action" absent | `git grep -n -i 'every action'` | no matches | PASS | Windows 11 |

Scratch scripts lived in the OS temp dir under names starting `judge` (outside the repo).

## Findings (each reproduced by a script in this session)

**F1 HIGH: two processes sharing one state home produce a false "broken" and a forked chain.** receipts.py:63 uses `threading.Lock()` only, and head/count are cached in memory (receipts.py:149 compares the log against the cached count). Hermes commonly runs a CLI and a gateway or dashboard on one account, so both write the same `~/.hermes/baton`. Reproduced: ledger A appends, ledger B (same home) then reports `CHAIN BROKEN: log has 4 receipts, the anchor says 3` and refuses to append (sticky). Worse, two ledgers starting at zero and each appending once yield a log whose receipt 2 fails, and a fresh Ledger then reports broken permanently. No file lock, no re-read of the anchor before append. Effect: receipts silently stop (the hook swallows the refusal in `__init__.py` `_post_tool_call`) and `did_happen` answers NO for real calls. The selftest never interleaves two Ledger instances.

**F2 HIGH (reliability): a crash between the log write and the anchor write bricks the chain forever.** `append` writes the log and fsyncs (receipts.py:183) then calls `_save_anchor()` (receipts.py:187); not atomic. Simulated by restoring the old anchor: a new process reports `log has 4 receipts, the anchor says 3` and `append` returns None. Any kill or power loss at that instant looks identical to tampering and cannot recover without moving files by hand. The anchor is also rewritten in place with `O_TRUNC` (`_write_private`), so a crash mid-write leaves an unreadable anchor with the same outcome. Fix direction: write the anchor to a temp file then `os.replace`, and treat "log is exactly one valid receipt ahead of the anchor" as recoverable.

**F3 MEDIUM: README and docstring overstate what survives a restart.** README.md:50 and receipts.py:16 say it stops deletion and truncation and that only a key-reading process can "roll the log and anchor back together". Measured: (a) rollback needs NO key. Copy an old receipts.jsonl and receipts.anchor back (both were valid once): the same process catches it (`log has 3 receipts, the anchor says 5`), but a new process returns `CHAIN HOLDS: 3 receipts`, and `did_happen("send_email")` gives a clean "NO ... no matching receipt", so an erased action looks like it never happened. (b) Deleting the whole state folder, or only the key, then restarting returns code 2 `NO LOG: no receipts yet`, not 1; old files are renamed `*.orphaned-<stamp>` (receipts.py:77-81) and nothing is raised. In-memory detection holds only while one process lives. The docs should say rollback and wipe are undetected across a restart by anything with write access, key or not.

**F4 MEDIUM: O(n^2) append.** `append` re-reads and re-MACs the whole log on every call (receipts.py:166 then `_check`). Measured on Windows: 1500 appends took 23.5 s (about 23 ms for the 1500th), with an fsync per call. A long-lived gateway doing thousands of calls a day adds growing latency to each tool call.

**F5 LOW: README is internally inconsistent.** README.md:22 says "No network, no keys, no background work" while the same file documents a generated 32-byte key. README.md:10 still describes the tool as `seal` or `verify` only, though `chain` and `did_happen` exist, and the "What it adds" list never mentions the hook.

**F6 LOW: "never heals" is per-process.** receipts.py:154 `_mark` sets a sticky flag in memory only. After restoring the original file, a new `Ledger` returns `CHAIN HOLDS` (reproduced). Arguably right (the restored file is genuine) but it contradicts README.md:48 as written and leaves no on-disk trace of a tamper-then-restore.

**F7 LOW: cosmetic and privacy.** After the sticky mark the message doubles: `CHAIN BROKEN: CHAIN BROKEN at receipt 2 ...` (`_mark` strips the prefix, `_check` re-adds it). `args_sha256` is an unsalted hash of JSON, so low-entropy arguments (a short command like `ls`) can be confirmed by guessing; reproduced. Not a key leak. The selftest skips the key-mode assertion off posix (`os.name == "posix"`), so Windows key permissions are unverified (README admits the mode is not enforced there).

Checked and found sound: the key never appears in the log, anchor, `chain` result or `did_happen` result (selftest check plus my own raw and hex grep); state home resolves outside the plugin folder; HMAC comparison uses `compare_digest`; the thread lock prevents interleaved writes inside one process; `did_happen` trusts only a verified chain.

## Verdict

The branch does what its selftest claims and the claims survive independent re-run: 13/13 on Windows (with and without a space in TEMP) and on Linux via WSL (drvfs and native ext4); the original spaced-TEMP failure reproduces exactly on main and is fixed on the branch; my own forgery controls (unkeyed rewrite, one-byte edit, log plus unkeyed anchor, sticky refusal, did_happen on a tampered log) all report broken or NO; and the scrub is clean (no machine path, no em dash, host opt-in only, "tamper-proof" only negated). The weakness is outside what the selftest exercises: it is a single-process design with a non-atomic two-file commit, so two Hermes processes on one account (F1) or one badly timed crash (F2) permanently and silently stop receipts, and the stated guarantees (F3) hold only while one process lives, since rollback or wipe needs no key and is invisible after a restart. I would call it acceptable as a single-process, tamper-evident-within-a-session demo once the README is corrected for F3 and F5, and not yet ready to be presented as a durable audit log until F1 and F2 are fixed.


---
## Builder note after round 1 (not part of the judge's text)

receipts.py was rewritten after this judgement (commit following 'persistent 0600 key'): atomic anchor writes with a pending-intent step (F2), an OS file lock and re-read anchor so two processes can share the folder (F1), single-read verification (TOCTOU), fail-closed on a missing key, rollback detection, the touches_baton_home flag, and README fixes (F3, F5). F4 (append re-verifies the whole log) and F6 (a broken flag is per process) are accepted and disclosed. A second independent judge pass over the new code has not been run.

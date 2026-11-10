# What was tested

Evidence for the claims in the README. Re-run it yourself: `python3 selftest.py` (`python` on Windows) (22 checks, standard library only).

- selftest passes on Windows 11 (Python 3.14), on Windows with a temp folder whose name contains a space, and on Linux (Ubuntu 24.04, Python 3.12 and a real Linux host).
- `hermes plugins validate .` passes on Hermes 0.22.2 (14 of 14 checks, install security scan safe).
- Three independent reviews, each by a reviewer who did not write the code, tried to break it by running things: keyless edits, swapped, deleted and truncated receipts, a full rewrite with recomputed hashes, a rewrite of both log and anchor, a deleted key, rollback, crash windows, concurrent processes sharing one folder (including a first run on an empty folder), torn last lines, odd arguments and results, and the argument flag. Every keyless edit was caught. Findings from each pass were fixed and given a test, except the items listed below.

Known limits (also in the README):

- Not tamper-proof. Anything that can read the key file can forge a chain and an anchor, including an agent with shell access on the same account.
- Rolling the log and anchor back together is caught only by a process that already saw the newer count.
- Each tool call re-verifies the whole log, so very long logs are slower per call.
- A live process keeps the key in memory, so deleting the key under it is noticed after a restart.
- The seal is unkeyed: it detects change, it does not stop a deliberate rewrite of both file and seal (a selftest check shows it).

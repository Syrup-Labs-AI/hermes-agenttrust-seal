"""Baton receipts: tamper-evident receipts, one per tool call, in a local append-only jsonl log.

Pure stdlib, no Hermes imports, no network, no external credentials.

Design (threat model, stated plainly):
- Each receipt holds the tool name, sha256 of the arguments, sha256 of the result, UTC time, the
  previous receipt's hash, and its own hash. The hash is HMAC-SHA256 under a random 32-byte key made
  when the plugin loads. The key lives only in this process's memory. It is never written to disk,
  never logged, never returned by any tool.
- The newest receipt's hash and the receipt count (the anchor) also live only in memory.
  verify_chain compares the file to the anchor. Callers cannot supply their own head.
- Detects: edits, deletions, reordering, insertions, truncation, a wholesale rewrite with
  recomputed plain sha256 hashes, deletion of the file; all by anything that cannot read this
  process's memory.
- Does NOT protect against: a compromised Hermes host process, or anything that can read its
  memory (same-user debuggers, /proc/<pid>/mem). Not tamper-proof. Tamper-evident.
- Cost of memory-only keys: a restart starts a new chain in a new file; old files can no longer
  be verified by the plugin. That is why the key is not parked in a file the agent's own tools
  could read.
- The log proves what Hermes reported to this plugin, not that a tool did what it claimed.
"""
import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone

GENESIS = "0" * 64
_FIELDS = ("seq", "tool", "args_sha256", "result_sha256", "ts", "task_id", "prev")


def sha(data):
    if not isinstance(data, (bytes, bytearray)):
        data = str(data).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def args_hash(args):
    return sha(json.dumps(args, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=True))


def default_path():
    """BATON_RECEIPT_LOG wins; else the Hermes plugin data dir; else ~/.baton. One file per process run."""
    env = os.environ.get("BATON_RECEIPT_LOG")
    if env:
        return env
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    try:  # inside Hermes
        from plugins.plugin_storage import plugin_data_dir  # type: ignore
        base = str(plugin_data_dir("baton"))
    except Exception:
        base = os.path.join(os.path.expanduser("~"), ".baton")
    return os.path.join(base, f"receipts-{stamp}.jsonl")


class Ledger:
    """One chain. Key and anchor are instance attributes held in memory only."""

    def __init__(self, path=None):
        self._lock = threading.Lock()
        self.path = path or default_path()
        self._key = os.urandom(32)
        self._head = GENESIS
        self._count = 0
        self._broken = None  # reason string once a forgery or break is seen
        if os.path.isfile(self.path) and os.path.getsize(self.path) > 0:
            # never adopt a pre-existing log: its key is gone. Move it aside, start clean.
            os.replace(self.path, self.path + ".old-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))

    def _mac(self, rec):
        body = json.dumps({k: rec[k] for k in _FIELDS}, sort_keys=True, separators=(",", ":"))
        return hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()

    def _read(self):
        recs = []
        with open(self.path, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    recs.append(json.loads(line))
                except ValueError:
                    return recs, f"line {n} is not valid JSON"
        return recs, None

    def _check(self):
        """Returns (code, message). 0 holds, 1 broken, 2 no log yet."""
        if self._broken:
            return 1, f"CHAIN BROKEN: {self._broken}"
        if not os.path.isfile(self.path):
            if self._count == 0:
                return 2, f"NO LOG: no receipts yet in this run ({self.path})"
            return 1, "CHAIN BROKEN: log file was deleted"
        recs, err = self._read()
        if err:
            return 1, f"CHAIN BROKEN: {err}"
        prev = GENESIS
        for i, r in enumerate(recs, 1):
            try:
                ok = (r["seq"] == i and r["prev"] == prev
                      and hmac.compare_digest(str(r["hash"]), self._mac(r)))
            except (KeyError, TypeError):
                ok = False
            if not ok:
                return 1, f"CHAIN BROKEN at receipt {i} (edited, forged or reordered)"
            prev = r["hash"]
        if len(recs) != self._count or prev != self._head:
            return 1, (f"CHAIN BROKEN: log has {len(recs)} receipts but this run issued {self._count} "
                       "(receipts removed or added)")
        return 0, f"CHAIN HOLDS: {self._count} receipts, head {self._head}"

    def verify(self):
        with self._lock:
            code, msg = self._check()
            if code == 1:
                self._broken = self._broken or msg.replace("CHAIN BROKEN: ", "")
            return code, msg, (self._head if code == 0 else None)

    def append(self, tool, args, result, task_id=""):
        """Verify first; refuse to extend a broken chain. Returns the receipt, or None if refused."""
        with self._lock:
            if self._count > 0:
                code, msg = self._check()
                if code != 0:
                    self._broken = self._broken or msg.replace("CHAIN BROKEN: ", "")
                    return None
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            rec = {
                "seq": self._count + 1,
                "tool": str(tool),
                "args_sha256": args_hash(args),
                "result_sha256": sha(result if result is not None else ""),
                "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "task_id": str(task_id or ""),
                "prev": self._head,
            }
            rec["hash"] = self._mac(rec)
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            fd = os.open(self.path, flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._head, self._count = rec["hash"], rec["seq"]
            return rec

    def did_happen(self, tool, args=None, args_sha256=None):
        """Did this tool call happen? (happened, message, receipt). Yes only on a verified chain."""
        with self._lock:
            code, msg = self._check()
            if code != 0:
                if code == 1:
                    self._broken = self._broken or msg.replace("CHAIN BROKEN: ", "")
                return False, f"NO (cannot trust the log): {msg}", None
            want = args_sha256 or (args_hash(args) if args is not None else None)
            recs, _ = self._read()
            for r in reversed(recs):
                if r["tool"] == tool and (want is None or r["args_sha256"] == want):
                    return True, f"YES: receipt {r['seq']} at {r['ts']}", r
            return False, "NO: chain is intact and holds no matching receipt", None


# The plugin's own chain, created lazily so a plain import does not touch disk.
_DEFAULT = None
_DEFAULT_LOCK = threading.Lock()


def get():
    global _DEFAULT
    with _DEFAULT_LOCK:
        if _DEFAULT is None:
            _DEFAULT = Ledger()
        return _DEFAULT


def reset(path=None):
    """Start a new chain with a new key (used by tests)."""
    global _DEFAULT
    with _DEFAULT_LOCK:
        _DEFAULT = Ledger(path)
        return _DEFAULT


def append(tool, args, result, task_id=""):
    return get().append(tool, args, result, task_id)


def verify_chain():
    return get().verify()


def did_happen(tool, args=None, args_sha256=None):
    return get().did_happen(tool, args, args_sha256)

"""Baton receipts: tamper-evident receipts, one per tool call, in a local append-only jsonl log.

Pure stdlib, no Hermes imports, no network, no external credentials.

State lives in one folder, the Baton state home (BATON_HOME if set, else $HERMES_HOME/baton, else
~/.hermes/baton): receipts.jsonl (the log), receipts.key (32 random bytes, created on first run,
mode 0600 where the OS enforces it), receipts.anchor (newest hash and count, MAC'd with the key).
Nothing is written into the plugin install folder or the repo, and the key is never put in a seal,
a receipt, a log line or a tool result.

Each receipt holds the tool name, sha256 of the arguments, sha256 of the result, UTC time, the
previous receipt's hash, and its own hash, which is HMAC-SHA256 under the key. The anchor is also
kept in this process's memory and re-written after every append. verify never takes a head from
the caller. A broken chain is never extended and never heals.

Tamper-evident, not tamper-proof. It stops: an edit to the log after the fact by anything that
cannot read the key file, a rewrite with recomputed plain hashes, deletion, truncation, insertion,
reordering, and accidental change. It does NOT stop a process running as the same user that can
read the key file (including an agent with shell access on that account), and it cannot detect a
rollback of log and anchor together by such a process. Upgrade path (not built): hold the key under
a separate user, or in a hardware store. It proves what Hermes reported to this plugin, not that a
tool did what it claimed.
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


def state_home():
    env = os.environ.get("BATON_HOME")
    if env:
        return env
    hermes = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")
    return os.path.join(hermes, "baton")


def _write_private(path, data, mode="wb"):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, mode) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


class Ledger:
    def __init__(self, home=None):
        self._lock = threading.Lock()
        self.home = home or state_home()
        os.makedirs(self.home, exist_ok=True)
        self.path = os.path.join(self.home, "receipts.jsonl")
        self.key_path = os.path.join(self.home, "receipts.key")
        self.anchor_path = os.path.join(self.home, "receipts.anchor")
        self._broken = None
        if os.path.isfile(self.key_path) and os.path.getsize(self.key_path) == 32:
            with open(self.key_path, "rb") as f:
                self._key = f.read()
        else:
            if os.path.isfile(self.key_path) or os.path.isfile(self.anchor_path) or os.path.isfile(self.path):
                # key missing or damaged but state exists: the old chain can never verify. Set it aside.
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                for p in (self.key_path, self.anchor_path, self.path):
                    if os.path.isfile(p):
                        os.replace(p, p + ".orphaned-" + stamp)
            self._key = os.urandom(32)
            _write_private(self.key_path, self._key)
        self._head, self._count = GENESIS, 0
        self._load_anchor()

    def _mac_bytes(self, body):
        return hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()

    def _mac(self, rec):
        return self._mac_bytes(json.dumps({k: rec[k] for k in _FIELDS}, sort_keys=True, separators=(",", ":")))

    def _anchor_mac(self, head, count):
        return self._mac_bytes(f"anchor|{count}|{head}")

    def _save_anchor(self):
        data = json.dumps({"count": self._count, "head": self._head,
                           "mac": self._anchor_mac(self._head, self._count)})
        _write_private(self.anchor_path, data.encode("utf-8"))

    def _load_anchor(self):
        if not os.path.isfile(self.anchor_path):
            if os.path.isfile(self.path) and os.path.getsize(self.path) > 0:
                self._broken = "log exists but its anchor is missing"
            return
        try:
            with open(self.anchor_path, encoding="utf-8") as f:
                a = json.load(f)
            ok = hmac.compare_digest(str(a["mac"]), self._anchor_mac(a["head"], a["count"]))
        except (OSError, ValueError, KeyError, TypeError):
            ok = False
        if not ok:
            self._broken = "anchor file is unreadable or was edited without the key"
            return
        self._head, self._count = a["head"], int(a["count"])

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
                return 2, "NO LOG: no receipts yet"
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
            return 1, f"CHAIN BROKEN: log has {len(recs)} receipts, the anchor says {self._count} (removed or added)"
        return 0, f"CHAIN HOLDS: {self._count} receipts, head {self._head}"

    def _mark(self, msg):
        self._broken = self._broken or msg.replace("CHAIN BROKEN: ", "")

    def verify(self):
        with self._lock:
            code, msg = self._check()
            if code == 1:
                self._mark(msg)
            return code, msg, (self._head if code == 0 else None)

    def append(self, tool, args, result, task_id=""):
        """Verify first; refuse to extend a broken chain. Returns the receipt, or None if refused."""
        with self._lock:
            if self._count > 0 or self._broken:
                code, msg = self._check()
                if code != 0:
                    self._mark(msg)
                    return None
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
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._head, self._count = rec["hash"], rec["seq"]
            self._save_anchor()
            return rec

    def did_happen(self, tool, args=None, args_sha256=None):
        """Did this tool call happen? (happened, message, receipt). Yes only on a verified chain."""
        with self._lock:
            code, msg = self._check()
            if code != 0:
                if code == 1:
                    self._mark(msg)
                return False, f"NO (cannot trust the log): {msg}", None
            want = args_sha256 or (args_hash(args) if args is not None else None)
            recs, _ = self._read()
            for r in reversed(recs):
                if r["tool"] == tool and (want is None or r["args_sha256"] == want):
                    return True, f"YES: receipt {r['seq']} at {r['ts']}", r
            return False, "NO: chain is intact and holds no matching receipt", None


_DEFAULT = None
_DEFAULT_LOCK = threading.Lock()


def get():
    global _DEFAULT
    with _DEFAULT_LOCK:
        if _DEFAULT is None:
            _DEFAULT = Ledger()
        return _DEFAULT


def reset(home=None):
    """Replace the default ledger (tests, or after the state folder moved)."""
    global _DEFAULT
    with _DEFAULT_LOCK:
        _DEFAULT = Ledger(home)
        return _DEFAULT


def append(tool, args, result, task_id=""):
    return get().append(tool, args, result, task_id)


def verify_chain():
    return get().verify()


def did_happen(tool, args=None, args_sha256=None):
    return get().did_happen(tool, args, args_sha256)

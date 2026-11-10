"""Baton receipts: tamper-evident receipts, one per tool call, in a local append-only jsonl log.

Pure stdlib, no Hermes imports, no network, no external credentials.

State lives in one folder, the Baton state home (BATON_HOME if set, else $HERMES_HOME/baton, else
~/.hermes/baton): receipts.jsonl (the log), receipts.key (32 random bytes, created on first run,
mode 0600 where the OS enforces it), receipts.anchor (newest hash and count, MAC'd with the key),
receipts.lock (an OS lock so two Hermes processes can share the folder). Nothing is written into
the plugin install folder or the repo. The key is never put in a seal, a receipt, a log line or a
tool result.

Each receipt holds the tool name, sha256 of the arguments, sha256 of the result, UTC time, whether
a best-effort flag (true, false or "unknown") for whether the call's arguments name the Baton state folder, the previous receipt's hash, and its own hash,
which is HMAC-SHA256 under the key. The anchor is written before the log line (as "pending") and
promoted after, so a crash between the two is recoverable and nothing else is. verify never takes
a head from the caller. A broken chain is never extended. If state exists but the key is missing
or damaged, the ledger fails closed and stays broken until an operator clears the folder on
purpose (move or delete the Baton state folder; the old chain can no longer be verified).

Tamper-evident, not tamper-proof. It stops an edit to the log after the fact by anything that
cannot read the key file (a rewrite with recomputed plain hashes, deleted, truncated, inserted or
reordered receipts), and accidental change. It does NOT stop a process running as the same user
that can read the key file, including an agent with shell access on that account: it can forge a
valid chain and a valid anchor. Residual risks, stated plainly: (1) key-holder forgery;
(2) rollback of the log and the anchor together to an older consistent pair is caught only by a
process that has itself seen a newer count (it keeps the highest count in memory), not by a fresh
process; (3) touches_baton_home is best effort and bypassable by shell indirection; shell-like tools whose arguments cannot be analysed record "unknown", never false; (4) a replayed pre-promote anchor over the matching log is refused by a process that already saw the newer count, but a fresh process cannot tell it from a real crash; (5) the hashes of arguments and results are unsalted sha256, so low-entropy arguments are
guessable from the log. Upgrade path (not built): hold the key and a monotonic counter under a
separate OS user or in a hardware key store. The log proves what Hermes reported to this plugin,
not that a tool did what it claimed.
"""
import contextlib
import hashlib
import hmac
import json
import os
import posixpath
import threading
from datetime import datetime, timezone

GENESIS = "0" * 64
_FIELDS = ("seq", "tool", "args_sha256", "result_sha256", "ts", "task_id", "touches_baton_home", "prev")

try:  # OS file lock, so a CLI and a gateway can share the state folder
    import fcntl as _fcntl
    _msvcrt = None
except ImportError:  # Windows
    _fcntl = None
    import msvcrt as _msvcrt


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


def _norm(p):
    return os.path.normcase(os.path.abspath(p)).replace("\\", "/")


_SHELLISH = ("terminal", "shell", "bash", "exec", "run", "command", "cmd", "process", "script", "code")
_SHELL_KEYS = ("command", "cmd", "script", "code", "shell")
_BS = chr(92)
_MAX_DEPTH, _MAX_STRINGS, _MAX_LEN = 6, 500, 4096


def _strings(obj, out, state, depth=0):
    """Collect strings from tool arguments. Sets state["truncated"] if anything was skipped or cut."""
    if depth > _MAX_DEPTH:
        state["truncated"] = True
        return
    if isinstance(obj, str):
        if len(out) >= _MAX_STRINGS:
            state["truncated"] = True
            return
        if len(obj) > _MAX_LEN:
            state["truncated"] = True
        out.append(obj[:_MAX_LEN])
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _strings(k, out, state, depth + 1)
            _strings(v, out, state, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _strings(v, out, state, depth + 1)


def _expand(text, home):
    """Expand ~, $HOME, ${HOME}, %USERPROFILE%, $HERMES_HOME, $BATON_HOME (lexical, no filesystem)."""
    user = os.path.expanduser("~")
    values = {"HOME": os.environ.get("HOME", user), "USERPROFILE": os.environ.get("USERPROFILE", user),
              "HERMES_HOME": os.environ.get("HERMES_HOME", os.path.dirname(home)), "BATON_HOME": home}
    out = text
    for k, v in values.items():
        out = out.replace("${" + k + "}", v).replace("$" + k, v).replace("%" + k + "%", v)
    if out.startswith("~"):
        out = os.path.expanduser(out)
    return out.replace(_BS, "/")


def _unsafe_token(tok):
    """UNC, device and drive-relative forms: never run path logic on them (Windows would touch the network)."""
    t = tok.replace(_BS, "/")
    if t.startswith("//") or t.startswith("/??/") or "/?/" in t[:6] or "/./" in t[:6]:
        return True
    return len(t) >= 2 and t[1] == ":" and t[0].isalpha() and not t[2:3] == "/"


def touches_home(tool, args, home, home_real=None):
    """Best effort, never a guarantee. Purely lexical: nothing in args is ever handed to the filesystem
    (no realpath, no stat), so a UNC or device path in a tool argument cannot reach the network.
    True: the arguments clearly name the Baton folder (after expanding ~, $HOME, $HERMES_HOME,
    $BATON_HOME and normalizing .. segments). "unknown": a shell-like tool whose arguments cannot be
    analysed reliably, or arguments too large or deep to scan fully. False: nothing found in a
    non-shell tool that was scanned completely. Symlinks are resolved only for the trusted Baton
    folder itself (home_real, computed once at startup), never for argument strings."""
    needles = {_norm(home).lower(), _norm(home_real or home).lower()}
    strs, state = [], {"truncated": False}
    _strings(args, strs, state)
    shellish = (any(w in str(tool).lower() for w in _SHELLISH)
                or (isinstance(args, dict) and any(k in args for k in _SHELL_KEYS)))
    try:
        whole = json.dumps(args, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        whole = ""
        state["truncated"] = True
    texts = strs + ([whole] if whole else [])
    for text in texts:
        pieces = [text] + [t.strip("\"'`;|&()<>") for t in text.replace("=", " ").split()]
        for piece in pieces:
            if not piece:
                continue
            exp = _expand(piece, home)
            for cand in (piece, exp):
                low = cand.replace(_BS, "/").lower()
                if any(n in low for n in needles):
                    return True
            if _unsafe_token(piece) or _unsafe_token(exp):
                continue
            if "/" in exp or exp.startswith("."):
                low = posixpath.normpath(exp).lower()
                if any(low == n or low.startswith(n + "/") for n in needles):
                    return True
    if shellish or state["truncated"]:
        return "unknown"
    return False


def _write_private(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)  # atomic: readers see the old file or the new one, never half


class Ledger:
    def __init__(self, home=None):
        self._lock = threading.Lock()
        self.home = home or state_home()
        os.makedirs(self.home, exist_ok=True)
        self.path = os.path.join(self.home, "receipts.jsonl")
        self.key_path = os.path.join(self.home, "receipts.key")
        self.anchor_path = os.path.join(self.home, "receipts.anchor")
        self.lock_path = os.path.join(self.home, "receipts.lock")
        self.home_real = os.path.realpath(self.home)  # trusted path, resolved once
        self._broken = None
        self._key = None
        self._head, self._count = GENESIS, 0
        self._max_seen = 0  # highest count this process has seen: a rollback below it is caught
        state_exists = any(os.path.isfile(p) and os.path.getsize(p) > 0
                           for p in (self.path, self.anchor_path))
        if os.path.isfile(self.key_path) and os.path.getsize(self.key_path) == 32:
            with open(self.key_path, "rb") as f:
                self._key = f.read()
        elif state_exists or os.path.isfile(self.key_path):
            self._broken = "key missing or damaged while state exists"
        else:
            self._key = os.urandom(32)
            _write_private(self.key_path, self._key)
        if not self._broken:
            with self._flock():
                self._load_anchor()

    @contextlib.contextmanager
    def _flock(self):
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if _fcntl:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
            else:
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"0")
                os.lseek(fd, 0, 0)
                _msvcrt.locking(fd, _msvcrt.LK_LOCK, 1)
            yield
        finally:
            try:
                if _fcntl:
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
                else:
                    os.lseek(fd, 0, 0)
                    _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)

    def _mac_bytes(self, body):
        return hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()

    def _mac(self, rec):
        return self._mac_bytes(json.dumps({k: rec[k] for k in _FIELDS}, sort_keys=True, separators=(",", ":")))

    def _anchor_body(self, a):
        return f"anchor|{a['count']}|{a['head']}|{a.get('pending_count', '')}|{a.get('pending_head', '')}"

    def _save_anchor(self, count, head, pending_count=None, pending_head=None):
        a = {"count": count, "head": head}
        if pending_count is not None:
            a["pending_count"], a["pending_head"] = pending_count, pending_head
        a["mac"] = self._mac_bytes(self._anchor_body(a))
        _write_private(self.anchor_path, json.dumps(a).encode("utf-8"))

    def _read_anchor(self):
        """Returns the anchor dict or None; sets self._broken if it is damaged or edited."""
        if not os.path.isfile(self.anchor_path):
            return None
        try:
            with open(self.anchor_path, encoding="utf-8") as f:
                a = json.load(f)
            ok = hmac.compare_digest(str(a["mac"]), self._mac_bytes(self._anchor_body(a)))
            a["count"] = int(a["count"])
        except (OSError, ValueError, KeyError, TypeError):
            ok = False
        if not ok:
            self._mark("anchor file is unreadable or was edited without the key")
            return None
        return a

    def _load_anchor(self):
        a = self._read_anchor()
        if a:
            self._head, self._count = a["head"], a["count"]
            self._max_seen = max(self._max_seen, self._count)
        elif not self._broken and os.path.isfile(self.path) and os.path.getsize(self.path) > 0:
            self._mark("log exists but its anchor is missing")

    def _mark(self, msg):
        if not self._broken:
            self._broken = msg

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
        """Reads the log ONCE. Returns (code, message, records). 0 holds, 1 broken, 2 no log yet.
        Callers search the returned records, never re-read the file."""
        if self._broken:
            return 1, f"CHAIN BROKEN: {self._broken}", []
        a = self._read_anchor()
        if self._broken:
            return 1, f"CHAIN BROKEN: {self._broken}", []
        if a is None:
            if os.path.isfile(self.path) and os.path.getsize(self.path) > 0:
                self._mark("log exists but its anchor is missing")
                return 1, f"CHAIN BROKEN: {self._broken}", []
            a = {"count": 0, "head": GENESIS}
        if a["count"] < self._max_seen:
            self._mark(f"anchor count {a['count']} is below {self._max_seen} already seen (rolled back)")
            return 1, f"CHAIN BROKEN: {self._broken}", []
        if not os.path.isfile(self.path):
            if a["count"] == 0:
                return 2, "NO LOG: no receipts yet", []
            self._mark("log file was deleted")
            return 1, f"CHAIN BROKEN: {self._broken}", []
        recs, err = self._read()
        if err:
            self._mark(err)
            return 1, f"CHAIN BROKEN: {self._broken}", []
        prev, heads = GENESIS, [GENESIS]
        for i, r in enumerate(recs, 1):
            try:
                ok = (r["seq"] == i and r["prev"] == prev
                      and hmac.compare_digest(str(r["hash"]), self._mac(r)))
            except (KeyError, TypeError):
                ok = False
            if not ok:
                self._mark(f"receipt {i} was edited, forged or reordered")
                return 1, f"CHAIN BROKEN: {self._broken}", []
            prev = r["hash"]
            heads.append(prev)
        n = len(recs)
        if n == a["count"] and prev == a["head"]:
            pass
        elif (n == a["count"] + 1 and a.get("pending_count") == n and a.get("pending_head") == prev):
            self._save_anchor(n, prev)  # crash between pending and promote: accept once, promote now
        else:
            self._mark(f"log has {n} receipts, the anchor says {a['count']} (removed, added or rolled back)")
            return 1, f"CHAIN BROKEN: {self._broken}", []
        self._head, self._count = prev, n
        self._max_seen = max(self._max_seen, n)
        return 0, f"CHAIN HOLDS: {n} receipts, head {prev}", recs

    def verify(self):
        with self._lock, self._flock():
            code, msg, _recs = self._check()
            return code, msg, (self._head if code == 0 else None)

    def append(self, tool, args, result, task_id=""):
        """Verify first; refuse to extend a broken chain. Returns the receipt, or None if refused."""
        with self._lock, self._flock():
            if self._broken:
                return None
            code, _msg, _recs = self._check()
            if code == 1:
                return None
            rec = {
                "seq": self._count + 1,
                "tool": str(tool),
                "args_sha256": args_hash(args),
                "result_sha256": sha(result if result is not None else ""),
                "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "task_id": str(task_id or ""),
                "touches_baton_home": touches_home(tool, args, self.home, self.home_real),
                "prev": self._head,
            }
            rec["hash"] = self._mac(rec)
            self._save_anchor(self._count, self._head, rec["seq"], rec["hash"])  # intent first
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._head, self._count = rec["hash"], rec["seq"]
            self._max_seen = max(self._max_seen, self._count)
            self._save_anchor(self._count, self._head)  # promote
            return rec

    def did_happen(self, tool, args=None, args_sha256=None):
        """Did this tool call happen? (happened, message, receipt). Yes only on a verified chain,
        and the answer comes from the same records that were verified (no second read)."""
        with self._lock, self._flock():
            code, msg, recs = self._check()
            if code != 0:
                return False, f"NO (cannot trust the log): {msg}", None
            want = args_sha256 or (args_hash(args) if args is not None else None)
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

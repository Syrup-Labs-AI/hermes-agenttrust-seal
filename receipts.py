"""Baton receipts: tamper-evident receipts, one per tool call, in a local append-only jsonl log.

Pure stdlib, no Hermes imports, no network, no external credentials.

State lives in one folder, the Baton state home (BATON_HOME if set, else $HERMES_HOME/baton, else
~/.hermes/baton): receipts.jsonl (the log), receipts.key (32 random bytes, created on first run
under the lock with O_EXCL, mode 0600 where the OS enforces it), receipts.anchor (newest hash and
count, MAC'd with the key), receipts.lock (an OS lock so two Hermes processes can share the folder).
Nothing is written into the plugin install folder or the repo. The key is never put in a receipt, a
log line or a tool result.

Each receipt holds the tool name, sha256 of the arguments, sha256 of the result, UTC time, a
best-effort flag (true, false or "unknown") for whether the call's arguments name the Baton state
folder, the previous receipt's hash, and its own hash, which is HMAC-SHA256 under the key. The
anchor is written before the log line (as "pending") and promoted after, so a crash between the two
(including a torn last line) is recoverable and nothing else is. verify never takes a head from the
caller. A broken chain is never extended. If state exists but the key is missing or damaged at
startup, the ledger fails closed and stays broken until an operator moves the Baton state folder
aside on purpose (and the process restarts).

Tamper-evident, not tamper-proof. It stops an edit to the log after the fact by anything that
cannot read the key file (a rewrite with recomputed plain hashes, deleted, truncated, inserted or
reordered receipts), and accidental change. It does NOT stop a process running as the same user
that can read the key file, including an agent with shell access on that account: it can forge a
valid chain and a valid anchor. Residual risks, stated plainly: (1) key-holder forgery; (2)
rollback of the log and the anchor together to an older consistent pair is caught only by a process
that has itself seen a newer count, not by a fresh process; a replayed pre-promote anchor is the
same case; (3) deleting the log and the anchor together (key kept) looks like a fresh install;
(4) touches_baton_home is a conservative classifier: false only when every string is provably
non-path, so it is mostly "unknown" for file and shell tools; (5) hashes of arguments and results
are unsalted sha256, so low-entropy arguments are guessable from the log; (6) each tool call
re-verifies the whole log, so very long logs make every call slower. Upgrade path (not built): hold
the key and a monotonic counter under a separate OS user or in a hardware key store. The log proves
what Hermes reported to this plugin, not that a tool did what it claimed.
"""
import contextlib
import hashlib
import hmac
import json
import os
import posixpath
import threading
import time
from datetime import datetime, timezone

GENESIS = "0" * 64
_FIELDS = ("seq", "tool", "args_sha256", "result_sha256", "ts", "task_id", "touches_baton_home", "prev")
_ALL = frozenset(_FIELDS) | {"hash"}
LOCK_TIMEOUT_S = 30.0
DROPPED = 0  # receipts this process could not write (lock timeout, broken chain, errors)

try:  # OS file lock, so a CLI and a gateway can share the state folder
    import fcntl as _fcntl
    _msvcrt = None
except ImportError:  # Windows
    _fcntl = None
    import msvcrt as _msvcrt


def sha(data):
    if not isinstance(data, (bytes, bytearray)):
        try:
            data = str(data)
        except Exception:
            data = "<unprintable>"
        data = data.encode("utf-8", "backslashreplace")
    return hashlib.sha256(data).hexdigest()


def args_hash(args):
    try:
        text = json.dumps(args, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=True)
    except Exception:  # cycles, mixed-type keys, absurd depth
        try:
            text = repr(args)
        except Exception:
            text = "<unhashable>"
    return sha(text)


def state_home():
    env = os.environ.get("BATON_HOME")
    if env:
        return env
    hermes = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")
    return os.path.join(hermes, "baton")


def _norm(p):
    """Trusted paths only (the Baton home, the cwd). Never call this on a tool argument."""
    return os.path.normcase(os.path.abspath(p)).replace("\\", "/")


# ---- touches_baton_home: a conservative classifier, purely lexical ---------------------------------
_SHELLISH = ("terminal", "shell", "bash", "exec", "run", "command", "cmd", "process", "script", "code")
_SHELL_KEYS = ("command", "cmd", "script", "code", "shell")
_BS = chr(92)
_MAX_DEPTH, _MAX_STRINGS, _MAX_LEN, _MAX_WHOLE = 6, 500, 4096, 1000000
_HINTS = ("baton", "receipts.", ".hermes", "hermes_home")


def _strings(obj, state):
    """Iterative walk (no recursion). Returns strings; sets state["truncated"] if anything was cut."""
    out, stack = [], [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, str):
            if len(out) >= _MAX_STRINGS:
                state["truncated"] = True
                continue
            if len(cur) > _MAX_LEN:
                state["truncated"] = True
            out.append(cur[:_MAX_LEN])
        elif isinstance(cur, (dict, list, tuple, set, frozenset)):
            if depth >= _MAX_DEPTH:
                state["truncated"] = True
                continue
            items = []
            if isinstance(cur, dict):
                for k, v in cur.items():
                    items.append(k)
                    items.append(v)
            else:
                items.extend(cur)
            if len(items) > _MAX_STRINGS:
                state["truncated"] = True
                items = items[:_MAX_STRINGS]
            stack.extend((i, depth + 1) for i in items)
        elif isinstance(cur, (bytes, bytearray)):
            state["truncated"] = True  # cannot be read as a path reliably
        elif cur is None or isinstance(cur, (bool, int, float)):
            pass
        else:
            state["truncated"] = True  # an object we do not understand
    return out


def _expand(text, home):
    """Expand ~, $HOME, ${HOME}, %USERPROFILE%, $HERMES_HOME, $BATON_HOME. Returns every plausible reading
    (the HOME variable and the platform home can differ, e.g. a Windows shell), lexical only."""
    user = os.path.expanduser("~")
    homes = {os.environ.get("HOME") or user, user}
    profiles = {os.environ.get("USERPROFILE") or user, user}
    hermes = os.environ.get("HERMES_HOME")
    outs = []
    for h in sorted(homes):
        for u in sorted(profiles):
            values = {"HOME": h, "USERPROFILE": u, "HERMES_HOME": hermes or os.path.join(h, ".hermes"),
                      "BATON_HOME": home}
            out = text
            for k, v in values.items():
                out = out.replace("${" + k + "}", v).replace("$" + k, v).replace("%" + k + "%", v)
            if out.startswith("~"):
                out = h + out[1:]
            outs.append(out.replace(_BS, "/"))
    return sorted(set(outs))


def _unsafe_token(tok):
    """UNC, device and drive-relative forms: never run path logic on them (Windows could touch the network)."""
    t = tok.replace(_BS, "/")
    if t.startswith("//") or t.startswith("/??/") or t[:4] in ("/?/", "/./") or t[:3] in ("/?/", "/./"):
        return True
    return len(t) >= 2 and t[1] == ":" and t[0].isalpha() and t[2:3] != "/"


def _pathlike(tok):
    return any(c in tok for c in ("/", _BS, "~", "$", "%", "*", "?", "[")) or tok.startswith(".") \
        or (len(tok) >= 2 and tok[1] == ":")


def touches_home(tool, args, home, home_real=None):
    """Conservative, lexical classifier, never a guarantee. Argument strings are NEVER given to the
    filesystem (no realpath, exists, isfile, stat). Symlinks are resolved only for the trusted Baton
    folder (home_real, computed once at startup).

    True      the arguments name the Baton folder (after expanding ~, $HOME, $HERMES_HOME, $BATON_HOME,
              folding backslashes, joining relative paths with the cwd, and normalizing . and ..).
    False     only when every string is provably non-path (no slash, backslash, leading dot, tilde,
              $, % or glob character, no drive prefix, no Baton hint word), nothing was truncated,
              and the tool is not shell-like.
    "unknown" everything else: shell-like tools, any path-like string that did not match, UNC or
              device or drive-relative tokens, hint words, truncated or oversized or exotic arguments."""
    needles = {_norm(home).lower(), _norm(home_real or home).lower()}
    state = {"truncated": False}
    unknown = False
    try:
        strs = _strings(args, state)
        try:
            whole = json.dumps(args, default=str, ensure_ascii=False)
            if len(whole) > _MAX_WHOLE:
                state["truncated"] = True
                whole = whole[:_MAX_WHOLE]
        except Exception:
            whole = ""
            state["truncated"] = True
        cwd = _norm(os.getcwd())
        if any(cwd == n or cwd.startswith(n + "/") for n in needles):
            unknown = True  # a relative name resolves into the Baton folder
        shellish = (any(w in str(tool).lower() for w in _SHELLISH)
                    or (isinstance(args, dict) and any(k in args for k in _SHELL_KEYS)))
        for text in strs + ([whole] if whole else []):
            for piece in [text] + [t.strip("\"'`;|&()<>") for t in text.replace("=", " ").split()]:
                if not piece:
                    continue
                exps = _expand(piece, home)
                for cand in [piece] + exps:
                    if any(n in cand.replace(_BS, "/").lower() for n in needles):
                        return True
                low = piece.lower()
                if any(h in low for h in _HINTS):
                    unknown = True
                if _unsafe_token(piece) or any(_unsafe_token(x) for x in exps):
                    unknown = True
                    continue
                if _pathlike(piece) or any(_pathlike(x) for x in exps):
                    unknown = True  # path-like but not (yet) a match; resolve lexically below
                    for e in exps:
                        if "$" in e or "%" in e or "*" in e or "?" in e or "[" in e:
                            continue  # cannot resolve lexically
                        if not (e.startswith("/") or (len(e) >= 3 and e[1] == ":" and e[2] == "/")):
                            e = cwd + "/" + e
                        low = posixpath.normpath(e).lower()
                        if any(low == n or low.startswith(n + "/") for n in needles):
                            return True
        if shellish or state["truncated"] or unknown:
            return "unknown"
        return False
    except Exception:  # RecursionError or anything exotic: fail to unknown, never raise, never False
        return "unknown"


# ---- ledger ------------------------------------------------------------------------------------------
WRITE_RETRIES = 6  # another program reading the file on Windows can make one replace fail


def _write_private(path, data):
    tmp = path + ".tmp"
    delay, last = 0.01, None
    for _ in range(WRITE_RETRIES):
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)  # atomic: readers see the old file or the new one, never half
            _fsync_dir(os.path.dirname(os.path.abspath(path)))
            return
        except OSError as e:
            last = e
            time.sleep(delay)
            delay *= 2
    raise last


def _fsync_dir(d):
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:
        return  # Windows cannot open a directory this way
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class Ledger:
    def __init__(self, home=None):
        self._lock = threading.Lock()
        self.home = home or state_home()
        os.makedirs(self.home, exist_ok=True)
        self.home_real = os.path.realpath(self.home)  # trusted path, resolved once
        self.path = os.path.join(self.home, "receipts.jsonl")
        self.key_path = os.path.join(self.home, "receipts.key")
        self.anchor_path = os.path.join(self.home, "receipts.anchor")
        self.lock_path = os.path.join(self.home, "receipts.lock")
        self._broken = None
        self._key = None
        self._head, self._count = GENESIS, 0
        self._promote_failed = False
        self._max_seen = 0  # highest count this process has seen: a rollback below it is caught
        with self._flock():  # key creation is under the lock, so two first-run processes agree
            state_exists = any(os.path.isfile(p) and os.path.getsize(p) > 0
                               for p in (self.path, self.anchor_path))
            if os.path.islink(self.key_path) or self._key_unsafe():
                self._broken = "key file is a link or is readable or owned by another account"
            elif os.path.isfile(self.key_path) and os.path.getsize(self.key_path) == 32:
                with open(self.key_path, "rb") as f:
                    self._key = f.read()
                self._check_pin()
            elif state_exists or os.path.isfile(self.key_path):
                self._broken = "key missing or damaged while state exists"
            else:
                key = os.urandom(32)
                fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(key)
                    f.flush()
                    os.fsync(f.fileno())
                _fsync_dir(self.home)
                self._key = key
                self._write_pin()
            if not self._broken:
                self._load_anchor()

    def _pin_path(self):
        """Key fingerprint copy kept beside the Baton folder, not in it."""
        return os.path.join(os.path.dirname(self.home_real), "." + os.path.basename(self.home_real) + ".keypin")

    def _write_pin(self):
        pp = self._pin_path()
        tmp = f"{pp}.{os.getpid()}.new"
        try:
            if os.path.islink(pp):
                os.remove(pp)  # replace a planted link instead of writing through it
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(hashlib.sha256(self._key).hexdigest() + chr(10))
            os.replace(tmp, pp)
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass  # the pin is a second tripwire, never a reason to stop writing receipts

    def _check_pin(self):
        """A swapped key file with the old pin left in place is caught. Same-account code can still rewrite both."""
        pp = self._pin_path()
        if not os.path.isfile(pp):
            self._write_pin()  # first start after an upgrade: trust on first use
            return
        try:
            pin = open(pp, encoding="utf-8").read().strip()
        except OSError:
            return
        if pin != hashlib.sha256(self._key).hexdigest():
            self._broken = "key file does not match its fingerprint pin (key swapped?)"

    def _key_unsafe(self):
        """POSIX only: the key must be ours and closed to group and others. Windows relies on the profile folder."""
        if not hasattr(os, "getuid") or not os.path.isfile(self.key_path):
            return False
        st = os.stat(self.key_path)
        return st.st_uid != os.getuid() or bool(st.st_mode & 0o077)

    @contextlib.contextmanager
    def _flock(self):
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        locked = False
        try:
            if _fcntl:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
                locked = True
            else:
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"0")
                deadline = time.monotonic() + LOCK_TIMEOUT_S
                while True:
                    os.lseek(fd, 0, 0)
                    try:
                        _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise TimeoutError("baton state lock busy")
                        time.sleep(0.05)
            yield
        finally:
            try:
                if locked:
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
        """Returns (records, error, torn_offset). torn_offset is where an invalid FINAL line starts."""
        recs, offset, torn = [], 0, None
        with open(self.path, "rb") as f:
            data = f.read()
        lines = data.split(b"\n")
        for n, raw in enumerate(lines, 1):
            start = offset
            offset += len(raw) + 1
            if not raw.strip():
                continue
            try:
                recs.append(json.loads(raw.decode("utf-8")))
            except ValueError:
                last = all(not x.strip() for x in lines[n:])
                return recs, f"line {n} is not valid JSON", (start if last else None)
        return recs, None, torn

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
        replay_ok = (self._promote_failed and a.get("pending_count") == self._max_seen
                     and a.get("pending_head") == self._head)  # our own promote write failed: not a rollback
        if a["count"] < self._max_seen and not replay_ok:
            self._mark(f"anchor count {a['count']} is below {self._max_seen} already seen (rolled back)")
            return 1, f"CHAIN BROKEN: {self._broken}", []
        if not os.path.isfile(self.path):
            if a["count"] == 0:
                return 2, "NO LOG: no receipts yet, make one tool call", []
            self._mark("log file was deleted")
            return 1, f"CHAIN BROKEN: {self._broken}", []
        recs, err, torn = self._read()
        if err:
            if torn is not None and a.get("pending_count") == len(recs) + 1 and a["count"] == len(recs):
                # crash mid-write of the one line the pending anchor announced: it never landed
                with open(self.path, "r+b") as f:
                    f.truncate(torn)
                    f.flush()
                    os.fsync(f.fileno())
                err = None
            else:
                self._mark(err)
                return 1, f"CHAIN BROKEN: {self._broken}", []
        prev = GENESIS
        for i, r in enumerate(recs, 1):
            try:
                ok = (set(r) == _ALL and r["seq"] == i and r["prev"] == prev
                      and hmac.compare_digest(str(r["hash"]), self._mac(r)))
            except (KeyError, TypeError):
                ok = False
            if not ok:
                self._mark(f"receipt {i} was edited, forged or reordered")
                return 1, f"CHAIN BROKEN: {self._broken}", []
            prev = r["hash"]
        n = len(recs)
        if replay_ok and not (n == a.get("pending_count") and prev == a.get("pending_head")):
            # our promote write failed, so the log MUST hold exactly the pending receipt; anything else is a replay
            self._mark("pending receipt missing after failed promote")
            return 1, f"CHAIN BROKEN: {self._broken}", []
        if n == a["count"] and prev == a["head"]:
            pass
        elif n == a["count"] + 1 and a.get("pending_count") == n and a.get("pending_head") == prev:
            self._save_anchor(n, prev)  # crash between pending and promote: accept once, promote now
            self._promote_failed = False
        else:
            self._mark(f"log has {n} receipts, the anchor says {a['count']} (removed, added or rolled back)")
            return 1, f"CHAIN BROKEN: {self._broken}", []
        self._head, self._count = prev, n
        self._max_seen = max(self._max_seen, n)
        return 0, f"CHAIN HOLDS: {n} receipts, head {prev}", recs

    def verify(self):
        with self._lock, self._flock():
            code, msg, _recs = self._check()
            if DROPPED:
                msg += f" ({DROPPED} receipts could not be written by this process)"
            return code, msg, (self._head if code == 0 else None)

    def append(self, tool, args, result, task_id=""):
        """Verify first; refuse to extend a broken chain. Returns the receipt, or None if refused."""
        global DROPPED
        touches = touches_home(tool, args, self.home, self.home_real)  # outside the lock: can be slow
        args_h, result_h = args_hash(args), sha(result if result is not None else "")
        try:
            with self._lock, self._flock():
                if self._broken:
                    DROPPED += 1
                    return None
                code, _msg, _recs = self._check()
                if code == 1:
                    DROPPED += 1
                    return None
                rec = {
                    "seq": self._count + 1,
                    "tool": str(tool),
                    "args_sha256": args_h,
                    "result_sha256": result_h,
                    "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "task_id": str(task_id or ""),
                    "touches_baton_home": touches,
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
                try:
                    self._save_anchor(self._count, self._head)  # promote
                    self._promote_failed = False
                except OSError:
                    self._promote_failed = True  # the receipt IS written; the next check promotes it
                return rec
        except Exception:
            DROPPED += 1
            raise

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

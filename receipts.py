"""Baton receipts: one hashed receipt per tool call, chained, in a local append-only jsonl log.

Pure stdlib, no Hermes imports, no network, no credentials. Each receipt holds the tool name,
sha256 of its arguments, sha256 of its result, UTC time, the previous receipt's hash, and its
own hash (sha256 over those fields). Editing, deleting or reordering any receipt that is
followed by another one breaks the chain. Dropping the newest receipts is only detectable if
the caller kept the head hash from earlier (see verify_chain expected_head).
"""
import hashlib
import json
import os
import threading
from datetime import datetime, timezone

GENESIS = "0" * 64
_LOCK = threading.Lock()
_FIELDS = ("seq", "tool", "args_sha256", "result_sha256", "ts", "task_id", "prev")


def log_path():
    """BATON_RECEIPT_LOG wins; else the Hermes plugin data dir if importable; else ~/.baton/receipts.jsonl."""
    env = os.environ.get("BATON_RECEIPT_LOG")
    if env:
        return env
    try:  # inside Hermes
        from plugins.plugin_storage import plugin_data_dir  # type: ignore
        return os.path.join(str(plugin_data_dir("baton")), "receipts.jsonl")
    except Exception:
        return os.path.join(os.path.expanduser("~"), ".baton", "receipts.jsonl")


def sha(data):
    if not isinstance(data, (bytes, bytearray)):
        data = str(data).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def args_hash(args):
    return sha(json.dumps(args, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=True))


def _digest(rec):
    return sha(json.dumps({k: rec[k] for k in _FIELDS}, sort_keys=True, separators=(",", ":")))


def _read(path):
    """Returns (records, error). A line that is not valid JSON is a chain error, never skipped."""
    if not os.path.isfile(path):
        return [], None
    recs = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                recs.append(json.loads(line))
            except ValueError:
                return recs, f"line {n} is not valid JSON"
    return recs, None


def append(tool, args, result, task_id="", path=None):
    """Append one receipt and return it."""
    path = path or log_path()
    with _LOCK:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        recs, _err = _read(path)
        prev = recs[-1].get("hash", GENESIS) if recs else GENESIS
        rec = {
            "seq": len(recs) + 1,
            "tool": str(tool),
            "args_sha256": args_hash(args),
            "result_sha256": sha(result if result is not None else ""),
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "task_id": str(task_id or ""),
            "prev": prev,
        }
        rec["hash"] = _digest(rec)
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
    return rec


def verify_chain(path=None, expected_head=None):
    """Recompute every hash and link. Returns (code, message, head).

    0 CHAIN HOLDS, 1 CHAIN BROKEN (tamper, gap, bad line, or head mismatch), 2 NO LOG.
    """
    path = path or log_path()
    if not os.path.isfile(path):
        return 2, f"NO LOG: {path} missing", None
    recs, err = _read(path)
    if err:
        return 1, f"CHAIN BROKEN: {err}", None
    prev = GENESIS
    for i, r in enumerate(recs, 1):
        try:
            ok = r["seq"] == i and r["prev"] == prev and r["hash"] == _digest(r)
        except (KeyError, TypeError):
            ok = False
        if not ok:
            return 1, f"CHAIN BROKEN at receipt {i}", None
        prev = r["hash"]
    if expected_head and expected_head != prev:
        return 1, "CHAIN BROKEN: head does not match the expected head (receipts removed or added)", prev
    return 0, f"CHAIN HOLDS: {len(recs)} receipts, head {prev}", prev


def did_happen(tool, args=None, args_sha256=None, path=None, expected_head=None):
    """Did this tool call happen? Returns (happened, message, receipt_or_None).

    Yes only if the chain verifies AND a receipt matches. A broken or missing chain answers no.
    """
    path = path or log_path()
    code, msg, _head = verify_chain(path, expected_head)
    if code != 0:
        return False, f"NO (cannot trust the log): {msg}", None
    want = args_sha256 or (args_hash(args) if args is not None else None)
    recs, _ = _read(path)
    for r in reversed(recs):
        if r["tool"] == tool and (want is None or r["args_sha256"] == want):
            return True, f"YES: receipt {r['seq']} at {r['ts']}", r
    return False, "NO: chain is intact and holds no matching receipt", None

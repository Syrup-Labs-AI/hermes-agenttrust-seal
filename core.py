"""Baton core: seal a file and verify the seal. Pure stdlib, no Hermes imports.

The seal is an unkeyed sha256 record: it detects change, it does not authenticate who wrote it.
Verify codes: 0 SEAL HOLDS, 1 SEAL BROKEN, 2 refused (no file, no seal, or unreadable seal).
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
from datetime import datetime, timezone

SEAL_SUFFIX = ".seal.json"


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_git():
    """Absolute path to git, never one found in the current folder or through a relative PATH entry."""
    cwd = os.path.normcase(os.path.realpath(os.getcwd()))
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d or not os.path.isabs(d) or d.startswith(("\\\\", "//")):
            continue
        if os.path.normcase(os.path.realpath(d)) == cwd:
            continue
        hit = shutil.which("git", path=d)
        if hit and os.path.isabs(hit):
            return hit
    return None


def _git_commit(path):
    try:
        git = _find_git()
        if not git:
            return "none"
        out = subprocess.run([git, "-C", os.path.dirname(os.path.abspath(path)), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        return out.stdout.strip() if out.returncode == 0 and out.stdout.strip() else "none"
    except (OSError, subprocess.SubprocessError):
        return "none"


def seal(path, author="agent", include_host=False, replace=False):
    """Write <path>.seal.json. Returns (code, message, seal_dict_or_None).

    The host name is recorded only when include_host=True (off by default: it is a privacy leak).
    A symbolic link as the file or as its seal is refused. An existing seal is never overwritten unless
    replace=True, which only the typed slash command (a person) can ask for, never the agent tool.
    """
    if not os.path.isfile(path):
        return 2, f"REFUSED: no such file {path}", None
    sp = path + SEAL_SUFFIX
    if os.path.islink(path) or os.path.islink(sp):
        return 2, "REFUSED: the file or its seal is a symbolic link", None
    if os.path.lexists(sp) and not replace:
        return 2, f"REFUSED: {sp} already exists. A person can replace it with /baton seal <file> --replace", None
    rec = {
        "file": os.path.basename(path),
        "sha256": _sha256(path),
        "bytes": os.path.getsize(path),
        "author": author,
        "sealed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": _git_commit(path),
    }
    if include_host:
        rec["host"] = socket.gethostname()
    tmp = f"{sp}.{os.getpid()}.new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rec, f)
            f.write("\n")
        if replace:
            os.replace(tmp, sp)
        else:
            try:
                os.link(tmp, sp)  # fails if a seal appeared meanwhile
            except FileExistsError:
                return 2, f"REFUSED: {sp} already exists", None
    finally:
        if os.path.lexists(tmp):
            os.remove(tmp)
    return 0, f"SEALED {path}  sha256 {rec['sha256'][:16]}...  by {author}  {rec['sealed_at']}", rec


def verify(path):
    """Check <path> against <path>.seal.json. Returns (code, message)."""
    if not os.path.isfile(path):
        return 2, f"REFUSED: no such file {path}"
    sp = path + SEAL_SUFFIX
    if not os.path.isfile(sp):
        return 2, f"NO SEAL: {sp} missing"
    try:
        with open(sp, encoding="utf-8") as f:
            want = json.load(f)["sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return 2, f"NO SEAL: {sp} is unreadable or has no sha256"
    if want == _sha256(path):
        return 0, f"SEAL HOLDS: {path} still matches its seal"
    return 1, f"SEAL BROKEN: {path} was changed after sealing"

"""Baton: a Hermes plugin that seals a file, verifies the seal (change detection, not proof against a deliberate rewrite of both), and keeps a receipt for every tool call.

Registers one tool (`baton`), one slash command (`/baton`) and one post_tool_call hook that
appends a keyed, chained, tamper-evident receipt per tool call (receipts.py). Thin wrappers over core.py.
"""
import json
import os
import re
import sys

# Hermes imports this folder as a package; the selftest loads it by path. Support both.
try:
    from . import core, receipts
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import core
    import receipts

SCHEMA = {
    "name": "baton",
    "description": (
        "Seal a file and verify the seal later (detects accidental change and edits that do not also rewrite the seal; not proof against a deliberate rewrite of both), and check the receipt log. "
        "action=seal writes <path>.seal.json (sha256, author, UTC time). "
        "action=verify returns holds=true only if the file still matches its seal. "
        "A missing file or missing seal is refused, never treated as a pass. "
        "action=chain verifies this run's tamper-evident receipt log (keyed hash chain, one receipt per tool call). "
        "action=did_happen answers yes or no: did tool <tool> run, optionally with args or args_sha256."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["seal", "verify", "chain", "did_happen"],
                       "description": "seal or verify a file; chain verifies the receipt log; did_happen checks a claim"},
            "path": {"type": "string", "description": "Path of the file to seal or verify"},
            "author": {"type": "string", "description": "Who is sealing (seal only). Default: agent"},
            "tool": {"type": "string", "description": "did_happen: tool name the claim is about"},
            "args": {"type": "object", "description": "did_happen: arguments the call is claimed to have used"},
            "args_sha256": {"type": "string", "description": "did_happen: sha256 of the arguments, instead of args"},
        },
        "required": ["action"],
    },
}


def run(action, path="", author="agent", **kw):
    """Shared by the tool and the slash command. Returns a dict with code, message, holds."""
    if action == "seal":
        code, msg, rec = core.seal(path, author or "agent", replace=bool(kw.get("replace")))
        return {"success": code == 0, "code": code, "message": msg, "seal": rec}
    if action == "verify":
        code, msg = core.verify(path)
        return {"success": code != 2, "code": code, "holds": code == 0, "message": msg}
    if action == "chain":
        code, msg, head = receipts.verify_chain()
        return {"success": code != 2, "code": code, "holds": code == 0, "head": head, "message": msg}
    if action == "did_happen":
        if not kw.get("tool"):
            return {"success": False, "code": 2, "message": "REFUSED: did_happen needs tool"}
        ok, msg, rec = receipts.did_happen(kw["tool"], kw.get("args"), kw.get("args_sha256"))
        return {"success": True, "code": 0 if ok else 1, "happened": ok, "message": msg, "receipt": rec}
    return {"success": False, "code": 2, "message": f"REFUSED: unknown action {action!r}"}


def _tool(params, **kwargs):
    del kwargs
    p = dict(params or {})
    p.pop("replace", None)  # replacing a seal is for a person typing the slash command, never the agent tool
    return json.dumps(run(p.pop("action", ""), p.pop("path", ""), p.pop("author", "agent"), **p))


_QUOTED = re.compile(r'"([^"]*)"|(\S+)')


def _tokens(text):
    return [a or b for a, b in _QUOTED.findall(text)]


def _slash(raw_args):
    """Paths may contain spaces: quote them, or give a bare path with no author."""
    raw = (raw_args or "").strip()
    head, _, rest = raw.partition(" ")
    rest = rest.strip()
    replace = False
    if head == "seal" and rest.endswith("--replace"):
        replace, rest = True, rest[:-len("--replace")].strip()
    if head in ("seal", "verify") and rest:
        bare = rest.strip('"')
        if os.path.isfile(bare):  # the whole remainder is one existing path, spaces and all
            return run(head, bare, replace=replace)["message"]
        t = _tokens(rest)
        author = t[1] if head == "seal" and len(t) > 1 else "agent"
        return run(head, t[0], author, replace=replace)["message"]
    if head == "chain":
        return run("chain")["message"]
    if head == "did" and rest:
        t = _tokens(rest)
        return run("did_happen", tool=t[0], args_sha256=t[1] if len(t) > 1 else None)["message"]
    return ("Usage: /baton seal <file> [author] [--replace] | verify <file> | chain | did <tool> [args_sha256]"
            " (quote paths that contain spaces)")


def _post_tool_call(tool_name="", args=None, result="", task_id="", **kwargs):
    """Observer hook: one receipt per tool call. Must never break the call it observes."""
    del kwargs
    try:
        receipts.append(tool_name, args, result, task_id)
    except Exception:
        pass
    return None


def register(ctx):
    ctx.register_tool(name="baton", toolset="baton", schema=SCHEMA, handler=_tool)
    ctx.register_command("baton", handler=_slash, description="Seal a file, verify its seal, check receipts",
                         args_hint="seal <file> [author] [--replace] | verify <file> | chain | did <tool>")
    ctx.register_hook("post_tool_call", _post_tool_call)

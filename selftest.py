#!/usr/bin/env python3
"""Baton selftest. Every check is a refusal: a tamper must be caught or the run fails.

Run: python selftest.py   (exit 0 and a SELFTEST PASS line, or exit 1 with the failing check)
Runs on Windows and Linux. Work happens in a temp dir whose name contains a space on purpose.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("baton_plugin", os.path.join(HERE, "__init__.py"),
                                              submodule_search_locations=[HERE])
baton = importlib.util.module_from_spec(spec)
sys.modules["baton_plugin"] = baton
spec.loader.exec_module(baton)
receipts = baton.receipts

CHECKS = []


def fail(msg):
    print(f"SELFTEST FAIL: {msg}")
    sys.exit(1)


def check(name):
    CHECKS.append(name)


class FakeCtx:
    def __init__(self):
        self.tools, self.commands, self.hooks = {}, {}, {}

    def register_tool(self, name, toolset, schema, handler):
        self.tools[name] = handler

    def register_command(self, name, handler, description="", args_hint=""):
        self.commands[name] = handler

    def register_hook(self, name, fn):
        self.hooks[name] = fn


def tool(ctx, **params):
    return json.loads(ctx.tools["baton"](params))


tmp = tempfile.mkdtemp(prefix="baton space ")  # a space in the path is the regression this guards
os.environ["BATON_HOME"] = os.path.join(tmp, "state")
try:
    ctx = FakeCtx()
    baton.register(ctx)

    # wiring: registered names must match plugin.yaml provides_tools / provides_hooks
    manifest = open(os.path.join(HERE, "plugin.yaml"), encoding="utf-8").read()
    if set(ctx.tools) != {"baton"} or "- baton" not in manifest:
        fail(f"tool wiring mismatch: {sorted(ctx.tools)}")
    if set(ctx.hooks) != {"post_tool_call"} or "- post_tool_call" not in manifest:
        fail(f"hook wiring mismatch: {sorted(ctx.hooks)}")
    check("wiring")

    # 1. seal holds
    f = os.path.join(tmp, "hand off.md")
    with open(f, "w", encoding="utf-8") as fh:
        fh.write("state: green\n")
    s = tool(ctx, action="seal", path=f, author="selftest")
    v = tool(ctx, action="verify", path=f)
    if not (s["success"] and v["holds"] and v["code"] == 0):
        fail(f"clean seal did not hold: {s} {v}")
    if "host" in s["seal"]:
        fail("host is recorded by default; it must be opt-in")
    check("seal holds, host off by default")

    # 2. tamper caught, through the slash command, on a path containing spaces (bare and quoted)
    with open(f, "a", encoding="utf-8") as fh:
        fh.write("state: red\n")
    for form in (f"verify {f}", f'verify "{f}"'):
        out = ctx.commands["baton"](form)
        if not out.startswith("SEAL BROKEN"):
            fail(f"tamper not caught for {form!r}: {out}")
    if tool(ctx, action="verify", path=f)["holds"]:
        fail("tamper reported as holding")
    check("file tamper caught, path with spaces")

    # 3. missing seal, missing file, corrupt seal all refused
    g = os.path.join(tmp, "never sealed.md")
    with open(g, "w", encoding="utf-8") as fh:
        fh.write("x")
    r = tool(ctx, action="verify", path=g)
    if r["code"] != 2 or r["holds"]:
        fail(f"missing seal not refused: {r}")
    if baton.core.verify(os.path.join(tmp, "ghost.md"))[0] != 2:
        fail("missing file not refused")
    with open(g + ".seal.json", "w", encoding="utf-8") as fh:
        fh.write("not json")
    if baton.core.verify(g)[0] != 2:
        fail("corrupt seal not refused")
    check("missing seal / file / corrupt seal refused")

    # 4. receipts: the hook writes one receipt per tool call and the keyed chain holds
    CALLS = (("terminal", {"command": "ls"}, "a.txt"), ("read_file", {"path": "x"}, "hello"),
             ("terminal", {"command": "pwd"}, "/w"))

    def fresh():
        """New chain, new key, 3 receipts. Returns (ctx, log path)."""
        home = os.path.join(tmp, f"state {len(CHECKS)}")
        receipts.reset(home)
        lp = os.path.join(home, "receipts.jsonl")
        c = FakeCtx()
        baton.register(c)
        for name, args, res in CALLS:
            c.hooks["post_tool_call"](tool_name=name, args=args, result=res, task_id="t1", duration_ms=5)
        return c, lp

    def lines_of(lp):
        with open(lp, encoding="utf-8") as fh:
            return fh.read().splitlines()

    def write(lp, lines):
        with open(lp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")

    ctx, log = fresh()
    if len(lines_of(log)) != 3:
        fail(f"expected 3 receipts, found {len(lines_of(log))}")
    if not tool(ctx, action="chain")["holds"]:
        fail("clean chain did not hold")
    home = os.path.dirname(log)
    keyb = open(os.path.join(home, "receipts.key"), "rb").read()
    if len(keyb) != 32:
        fail("key file is not 32 bytes")
    for fn in os.listdir(home):
        if fn != "receipts.key" and keyb in open(os.path.join(home, fn), "rb").read():
            fail(f"key material appears in {fn}")
    if os.name == "posix" and (os.stat(os.path.join(home, "receipts.key")).st_mode & 0o077):
        fail("key file is readable by group or others")
    if os.path.commonpath([os.path.abspath(home), HERE]) == HERE:
        fail("state home is inside the plugin folder")
    if keyb.hex() in json.dumps(tool(ctx, action="chain")):
        fail("tool result leaks the key")
    check("one receipt per tool call, keyed chain holds")

    # 5. did_happen: yes for a real call, no for one that never ran, no for the wrong arguments
    yes = tool(ctx, action="did_happen", tool="terminal", args={"command": "ls"})
    no_tool = tool(ctx, action="did_happen", tool="send_email", args={"to": "x"})
    no_args = tool(ctx, action="did_happen", tool="terminal", args={"command": "rm -rf /"})
    if not yes["happened"] or no_tool["happened"] or no_args["happened"]:
        fail(f"did_happen wrong: yes={yes['happened']} no_tool={no_tool['happened']} no_args={no_args['happened']}")
    check("did_happen yes/no")

    # 6. TAMPER A: edit one receipt in place; the chain must FAIL and did_happen must say no
    ctx, log = fresh()
    ln = lines_of(log)
    rec = json.loads(ln[1])
    rec["tool"] = "send_email"
    ln[1] = json.dumps(rec, sort_keys=True)
    write(log, ln)
    bad = tool(ctx, action="chain")
    if bad["holds"] or bad["code"] != 1:
        fail(f"edited receipt NOT caught: {bad}")
    if tool(ctx, action="did_happen", tool="send_email")["happened"]:
        fail("did_happen trusted a tampered log")
    check("TAMPER edit caught")

    # 7. TAMPER B (the forgery): rewrite the WHOLE log with a consistent plain-sha256 chain.
    #    An attacker who can write the file but cannot read the key does exactly this.
    ctx, log = fresh()
    forged, prev = [], receipts.GENESIS
    for i, (name, args, res) in enumerate(CALLS, 1):
        r = {"seq": i, "tool": name if i != 2 else "send_email", "args_sha256": receipts.args_hash(args),
             "result_sha256": receipts.sha(res), "ts": "2026-01-01T00:00:00Z", "task_id": "t1", "prev": prev}
        r["hash"] = receipts.sha(json.dumps({k: r[k] for k in receipts._FIELDS}, sort_keys=True,
                                            separators=(",", ":")))
        prev = r["hash"]
        forged.append(json.dumps(r, sort_keys=True))
    write(log, forged)
    if tool(ctx, action="chain")["holds"]:
        fail("FORGED unkeyed chain accepted")
    if tool(ctx, action="did_happen", tool="send_email")["happened"]:
        fail("did_happen believed a forged log")
    # also forged with a guessed key
    ctx, log = fresh()
    import hmac as _h, hashlib as _hl
    prev, forged = receipts.GENESIS, []
    for i, (name, args, res) in enumerate(CALLS, 1):
        r = {"seq": i, "tool": name, "args_sha256": receipts.args_hash(args), "result_sha256": receipts.sha(res),
             "ts": "2026-01-01T00:00:00Z", "task_id": "t1", "prev": prev}
        body = json.dumps({k: r[k] for k in receipts._FIELDS}, sort_keys=True, separators=(",", ":"))
        r["hash"] = _h.new(b"guessed-key", body.encode(), _hl.sha256).hexdigest()
        prev = r["hash"]
        forged.append(json.dumps(r, sort_keys=True))
    write(log, forged)
    if tool(ctx, action="chain")["holds"]:
        fail("chain forged with a wrong key accepted")
    check("TAMPER forgery caught (unkeyed rewrite and wrong-key rewrite)")

    # 8. TAMPER C: delete a middle receipt; truncate the tail; delete the file; append a fake. No caller head.
    for label, mutate in (("middle deleted", lambda l: [l[0], l[2]]),
                          ("tail truncated", lambda l: l[:2]),
                          ("duplicate appended", lambda l: l + [l[-1]]),
                          ("emptied", lambda l: [])):
        ctx, log = fresh()
        write(log, mutate(lines_of(log)))
        if tool(ctx, action="chain")["holds"]:
            fail(f"{label} NOT caught")
    ctx, log = fresh()
    os.remove(log)
    if tool(ctx, action="chain")["holds"]:
        fail("deleted log file NOT caught")
    if "expected_head" in json.dumps(baton.SCHEMA):
        fail("caller-supplied head is still accepted")
    check("TAMPER delete/truncate/append/empty/file-delete caught by the in-memory anchor")

    # 8b. TAMPER D: attacker rewrites the log AND the anchor with plain (unkeyed) hashes; a restarted
    #     process (new Ledger over the same state home) must refuse it. Also a clean restart must hold.
    ctx, log = fresh()
    home = os.path.dirname(log)
    again = receipts.Ledger(home)
    if again.verify()[0] != 0:
        fail("clean chain did not verify after a restart")
    if again.append("terminal", {"command": "id"}, "u") is None or again.verify()[0] != 0:
        fail("could not extend a clean chain after a restart")
    prev, forged = receipts.GENESIS, []
    for i, (name, args, res) in enumerate(CALLS, 1):
        r = {"seq": i, "tool": name if i != 2 else "send_email", "args_sha256": receipts.args_hash(args),
             "result_sha256": receipts.sha(res), "ts": "2026-01-01T00:00:00Z", "task_id": "t1", "prev": prev}
        r["hash"] = receipts.sha(json.dumps({k: r[k] for k in receipts._FIELDS}, sort_keys=True,
                                            separators=(",", ":")))
        prev = r["hash"]
        forged.append(json.dumps(r, sort_keys=True))
    write(log, forged)
    with open(os.path.join(home, "receipts.anchor"), "w", encoding="utf-8") as fh:
        json.dump({"count": 3, "head": prev, "mac": receipts.sha("anchor|3|" + prev)}, fh)
    restarted = receipts.Ledger(home)
    if restarted.verify()[0] != 1 or restarted.did_happen("send_email")[0]:
        fail("full forgery of log AND anchor accepted after restart")
    if restarted.append("terminal", {}, "x") is not None:
        fail("extended a forged chain")
    check("TAMPER log+anchor rewrite caught after restart; clean restart holds and extends")

    # 9. a broken chain is not extended; the break is sticky even if the file is restored
    ctx, log = fresh()
    good = lines_of(log)
    write(log, [good[0], good[2]])
    ctx.hooks["post_tool_call"](tool_name="terminal", args={"command": "id"}, result="u", task_id="t1")
    if len(lines_of(log)) != 2:
        fail("a receipt was appended to a broken chain")
    write(log, good)
    if tool(ctx, action="chain")["holds"]:
        fail("broken chain healed itself")
    check("broken chain refused, not extended, stays broken")

    # 10. missing log in a fresh run is refused, not a pass
    receipts.reset(os.path.join(tmp, "empty state"))
    ctx = FakeCtx()
    baton.register(ctx)
    if tool(ctx, action="chain")["code"] != 2 or tool(ctx, action="did_happen", tool="terminal")["happened"]:
        fail("missing log not refused")
    check("no log refused")

    # 11. scrub: no machine paths in the shipped source
    for name in ("core.py", "receipts.py", "__init__.py", "selftest.py", "plugin.yaml", "README.md"):
        text = open(os.path.join(HERE, name), encoding="utf-8").read()
        if "/home/" + "hermes" in text:
            fail(f"machine path left in {name}")
    check("no machine paths")
finally:
    os.environ.pop("BATON_HOME", None)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"SELFTEST PASS ({len(CHECKS)}/{len(CHECKS)}): " + "; ".join(CHECKS))

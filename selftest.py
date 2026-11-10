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
log = os.path.join(tmp, "receipts.jsonl")
os.environ["BATON_RECEIPT_LOG"] = log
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

    # 4. receipts: the hook writes one receipt per tool call and the chain holds
    for name, args, res in (("terminal", {"command": "ls"}, "a.txt"),
                            ("read_file", {"path": "x"}, "hello"),
                            ("terminal", {"command": "pwd"}, "/w")):
        ctx.hooks["post_tool_call"](tool_name=name, args=args, result=res, task_id="t1", duration_ms=5)
    with open(log, encoding="utf-8") as fh:
        n = len([x for x in fh if x.strip()])
    if n != 3:
        fail(f"expected 3 receipts, found {n}")
    c = tool(ctx, action="chain")
    if not c["holds"]:
        fail(f"clean chain did not hold: {c}")
    head = c["head"]
    check("one receipt per tool call, chain holds")

    # 5. did_happen: yes for a real call, no for one that never ran, no for the wrong arguments
    yes = tool(ctx, action="did_happen", tool="terminal", args={"command": "ls"})
    no_tool = tool(ctx, action="did_happen", tool="send_email", args={"to": "x"})
    no_args = tool(ctx, action="did_happen", tool="terminal", args={"command": "rm -rf /"})
    if not yes["happened"] or no_tool["happened"] or no_args["happened"]:
        fail(f"did_happen wrong: yes={yes['happened']} no_tool={no_tool['happened']} no_args={no_args['happened']}")
    check("did_happen yes/no")

    # 6. TAMPER: edit one receipt in the middle; the chain must FAIL and did_happen must say no
    with open(log, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    rec = json.loads(lines[1])
    rec["tool"] = "send_email"  # rewrite history: pretend the 2nd call was something else
    lines[1] = json.dumps(rec, sort_keys=True)
    with open(log, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    bad = tool(ctx, action="chain")
    if bad["holds"] or bad["code"] != 1:
        fail(f"edited receipt NOT caught: {bad}")
    if tool(ctx, action="did_happen", tool="send_email")["happened"]:
        fail("did_happen trusted a tampered log")
    check("receipt edit caught (chain fails, did_happen says no)")

    # 7. TAMPER: delete a middle receipt, and truncate the tail (needs the saved head)
    rec["tool"] = "read_file"
    lines[1] = json.dumps(rec, sort_keys=True)
    with open(log, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    if not tool(ctx, action="chain", expected_head=head)["holds"]:
        fail("restored log should hold")
    with open(log, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join([lines[0], lines[2]]) + "\n")
    if tool(ctx, action="chain")["holds"]:
        fail("deleted middle receipt NOT caught")
    with open(log, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines[:2]) + "\n")
    if tool(ctx, action="chain")["holds"] is not True:
        fail("a truncated chain is internally valid (documented limit)")
    if tool(ctx, action="chain", expected_head=head)["holds"]:
        fail("truncated tail NOT caught with the saved head")
    check("deleted receipt caught; truncation caught with saved head")

    # 8. missing log is refused, not a pass
    os.remove(log)
    if tool(ctx, action="chain")["code"] != 2 or tool(ctx, action="did_happen", tool="terminal")["happened"]:
        fail("missing log not refused")
    check("missing log refused")

    # 9. scrub: no machine paths in the shipped source
    for name in ("core.py", "receipts.py", "__init__.py", "selftest.py", "plugin.yaml", "README.md"):
        text = open(os.path.join(HERE, name), encoding="utf-8").read()
        if "/home/" + "hermes" in text:
            fail(f"machine path left in {name}")
    check("no machine paths")
finally:
    os.environ.pop("BATON_RECEIPT_LOG", None)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"SELFTEST PASS ({len(CHECKS)}/{len(CHECKS)}): " + "; ".join(CHECKS))

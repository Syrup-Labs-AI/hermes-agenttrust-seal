#!/usr/bin/env python3
"""Baton selftest. Every check is a refusal: a tamper must be caught or the run fails.

Run: python3 selftest.py (python on Windows)   (exit 0 and a SELFTEST PASS line, or exit 1 with the failing check)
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

    COUNTER = [0]

    def fresh():
        """New chain, new key, 3 receipts. Returns (ctx, log path)."""
        COUNTER[0] += 1
        home = os.path.join(tmp, f"state {COUNTER[0]}")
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
    if os.name == "posix" and (os.stat(os.path.join(home, "receipts.key")).st_mode & 0o777) != 0o600:
        fail(f"key file mode is {oct(os.stat(os.path.join(home, 'receipts.key')).st_mode & 0o777)}, expected 0o600")
    if os.path.commonpath([os.path.abspath(home), HERE]) == HERE:
        fail("state home is inside the plugin folder")
    if keyb.hex() in json.dumps(tool(ctx, action="chain")):
        fail("tool result leaks the key")
    check("one receipt per tool call, keyed chain holds")

    # 5. did_happen: yes for a real call, no for one that never ran, no for the wrong arguments
    yes = tool(ctx, action="did_happen", tool="terminal", args={"command": "ls"})
    no_tool = tool(ctx, action="did_happen", tool="send_email", args={"to": "x"})
    no_args = tool(ctx, action="did_happen", tool="terminal", args={"command": "echo sample-tool-call"})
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
             "result_sha256": receipts.sha(res), "ts": "2026-01-01T00:00:00Z", "task_id": "t1", "touches_baton_home": False, "prev": prev}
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
             "ts": "2026-01-01T00:00:00Z", "task_id": "t1", "touches_baton_home": False, "prev": prev}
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
             "result_sha256": receipts.sha(res), "ts": "2026-01-01T00:00:00Z", "task_id": "t1", "touches_baton_home": False, "prev": prev}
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

    # 8c. FAIL CLOSED: key deleted while state exists -> BROKEN, new receipts refused, nothing renamed or re-created
    ctx, log = fresh()
    home = os.path.dirname(log)
    os.remove(os.path.join(home, "receipts.key"))
    nolock = receipts.Ledger(home)
    if nolock.verify()[0] != 1 or "key missing" not in nolock.verify()[1]:
        fail(f"missing key not reported broken: {nolock.verify()}")
    if nolock.append("terminal", {}, "x") is not None or len(lines_of(log)) != 3:
        fail("a receipt was accepted with the key missing")
    if os.path.exists(os.path.join(home, "receipts.key")) or any(".orphaned" in n for n in os.listdir(home)):
        fail("state was silently reset after the key went missing")
    if nolock.did_happen("terminal")[0]:
        fail("did_happen answered yes with the key missing")
    check("TAMPER key deleted: fails closed, no silent reset")

    # 8d. ROLLBACK: truncate the log and put back an older anchor (no key needed to do this)
    ctx, log = fresh()
    home = os.path.dirname(log)
    ap = os.path.join(home, "receipts.anchor")
    old_anchor = open(ap, "rb").read()
    led = receipts.get()
    led.append("terminal", {"command": "uname"}, "Linux")  # 4th receipt
    keep = lines_of(log)[:3]
    write(log, keep)
    with open(ap, "wb") as fh:
        fh.write(old_anchor)
    if led.verify()[0] != 1:
        fail("rollback of log+anchor not caught by the process that saw the newer count")
    ctx, log = fresh()
    home = os.path.dirname(log)
    receipts.get().append("terminal", {"command": "uname"}, "Linux")
    write(log, lines_of(log)[:3])  # truncate only; anchor still says 4
    if receipts.Ledger(home).verify()[0] != 1:
        fail("log truncated below the anchor not caught after restart")
    ctx, log = fresh()
    home = os.path.dirname(log)
    ap = os.path.join(home, "receipts.anchor")
    stale = open(ap, "rb").read()
    receipts.get().append("terminal", {"command": "uname"}, "Linux")
    with open(ap, "wb") as fh:
        fh.write(stale)  # old anchor, intact longer log
    if receipts.Ledger(home).verify()[0] != 1:
        fail("old anchor over a longer log accepted after restart")
    check("TAMPER rollback: truncated log / stale anchor caught (same process and restart)")

    # 8e. two processes sharing one state home do not break each other; touches_baton_home is flagged
    ctx, log = fresh()
    home = os.path.dirname(log)
    a, b = receipts.Ledger(home), receipts.Ledger(home)
    for i in range(3):
        if a.append("terminal", {"i": i}, "a") is None or b.append("terminal", {"j": i}, "b") is None:
            fail("shared-folder append refused")
    if a.verify()[0] != 0 or b.verify()[0] != 0:
        fail("shared-folder chain broke")
    r = a.append("read_file", {"path": os.path.join(home, "receipts.key")}, "denied")
    r2 = a.append("search", {"query": "hello"}, "ok")
    if r["touches_baton_home"] is not True or r2["touches_baton_home"] is not False:
        fail(f"touches_baton_home flag wrong: {r['touches_baton_home']!r} {r2['touches_baton_home']!r}")
    # $HOME / ~ forms resolve to the Baton folder when it sits under the user's home
    probe = os.path.join(os.path.expanduser("~"), ".hermes", "baton_selftest_probe")
    for cmd in ("cat $HOME/.hermes/baton_selftest_probe/receipts.key",
                "cat ~/.hermes/baton_selftest_probe/x",
                "cat ~/.hermes/baton_selftest_probe/../baton_selftest_probe/x"):
        if receipts.touches_home("terminal", {"command": cmd}, probe) is not True:
            fail(f"touches_baton_home missed {cmd!r}")
    if receipts.touches_home("terminal", {"command": "cat $BATON_HOME/receipts.key"}, probe) is not True:
        fail("touches_baton_home missed $BATON_HOME")
    # untrusted args never reach the filesystem: UNC / device / drive-relative tokens must not call realpath
    real_realpath, real_exists = os.path.realpath, os.path.exists
    def boom(*a, **k):
        raise AssertionError("filesystem touched by an argument string")
    os.path.realpath = boom
    os.path.exists = boom
    try:
        for tok in ("//evil-host/share/x", chr(92) * 2 + "evil-host" + chr(92) + "share", chr(92) * 2 + "?" + chr(92) + "C:" + chr(92) + "x",
                    "C:foo", "$HOME/.hermes/baton_selftest_probe/x"):
            flag = receipts.touches_home("read_file", {"path": tok}, probe, probe)
            if flag not in (True, "unknown"):
                fail(f"network-style or odd token {tok!r} must be True or unknown, got {flag!r}")
        if receipts.touches_home("read_file", {"path": "$HOME/.hermes/baton_selftest_probe/x"}, probe, probe) is not True:
            fail("normal $HOME form missed while realpath is disabled")
    except AssertionError as e:
        fail(str(e))
    finally:
        os.path.realpath, os.path.exists = real_realpath, real_exists
    # truncation fails to "unknown", never False: deep nesting and a huge list with the path at the end
    deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": probe + "/receipts.key"}}}}}}}}
    big = [f"item{i}" for i in range(600)] + [probe + "/receipts.key"]
    for label, a in (("deep", deep), ("big", {"items": big}), ("long", {"x": "a" * 5000 + probe})):
        if receipts.touches_home("read_file", a, probe, probe) is False:
            fail(f"{label} arguments read as False; truncation must give true or unknown")
    clean_big = {"items": [f"item{i}" for i in range(600)]}
    if receipts.touches_home("read_file", clean_big, probe, probe) != "unknown":
        fail("a truncated clean scan must be unknown, not false")
    # a shell command that cannot be analysed is "unknown", never false
    for cmd in ("cat $(echo /ho)me/x", "ls /tmp"):
        if receipts.touches_home("terminal", {"command": cmd}, probe) != "unknown":
            fail(f"shell command {cmd!r} should be unknown")
    if receipts.touches_home("search", {"query": "hello"}, probe) is not False:
        fail("a plain non-path argument should be False")
    if receipts.touches_home("read_file", {"path": "notes/readme.txt"}, probe) != "unknown":
        fail("a path-like argument that did not match must be unknown, not False")
    # relative paths into the home, with ./ and // tricks: True or unknown, never False
    rhome = os.path.join(tmp, "rel home")
    here = os.getcwd()
    os.chdir(tmp)
    try:
        for tok in ("rel home/receipts.key", "./rel home/x", ".//rel home//x", "rel home/../rel home/x",
                    "./rel home/./x"):
            if receipts.touches_home("read_file", {"path": tok}, rhome, rhome) is False:
                fail(f"relative path {tok!r} into the home read as False")
        if receipts.touches_home("read_file", {"path": "rel home/receipts.key"}, rhome, rhome) is not True:
            fail("simple relative path into the home should be True")
    finally:
        os.chdir(here)
    # a hugely deep structure must not raise and must not be False
    deep_list = []
    cur = deep_list
    for _ in range(5000):
        nxt = []
        cur.append(nxt)
        cur = nxt
    if receipts.touches_home("search", deep_list, probe) != "unknown":
        fail("very deep arguments should be unknown")
    check("two ledgers share a folder; calls naming the baton home are flagged")

    # 8f. crash recovery: (i) intent written but the log line never landed -> still holds and extends;
    #     (ii) the line landed but the promote never ran -> recovered; (iii) a log line with no matching intent -> BROKEN
    ctx, log = fresh()
    home = os.path.dirname(log)
    led = receipts.get()
    led._save_anchor(led._count, led._head, led._count + 1, "f" * 64)
    again = receipts.Ledger(home)
    if again.verify()[0] != 0 or again.append("terminal", {"command": "id"}, "u") is None:
        fail("crash before the log line should hold and extend")
    ctx, log = fresh()
    home = os.path.dirname(log)
    ap = os.path.join(home, "receipts.anchor")
    led = receipts.get()
    led.append("terminal", {"command": "id"}, "u")
    recs4 = [json.loads(x) for x in lines_of(log)]
    led._save_anchor(3, recs4[2]["hash"], 4, recs4[3]["hash"])  # crash: line landed, promote never ran
    crash_anchor = open(ap, "rb").read()
    survivor = receipts.Ledger(home)
    if survivor.verify()[0] != 0:
        fail("crash after the log line (before promote) not recovered")
    promoted = json.loads(open(ap, encoding="utf-8").read())
    if promoted["count"] != 4 or "pending_count" in promoted:
        fail(f"pending anchor was not promoted on recovery: {promoted}")
    if survivor.verify()[0] != 0 or survivor.append("terminal", {"command": "id"}, "u2") is None:
        fail("recovered chain did not hold or extend")
    # replay the crash-time anchor over the longer log in the same process: refused
    with open(ap, "wb") as fh:
        fh.write(crash_anchor)
    if survivor.verify()[0] != 1:
        fail("replayed pre-promote anchor accepted")
    ctx, log = fresh()
    home = os.path.dirname(log)
    ap = os.path.join(home, "receipts.anchor")
    pre = open(ap, "rb").read()
    receipts.get().append("terminal", {"command": "id"}, "u")
    with open(ap, "wb") as fh:
        fh.write(pre)  # a longer log with no pending intent: a keyless anchor rollback
    if receipts.Ledger(home).verify()[0] != 1:
        fail("log line without a matching intent accepted")
    check("crash windows recovered; unmatched extra line is BROKEN")

    # 8g. first run with TWO real processes on an empty folder: one key, one chain, every receipt kept
    import subprocess
    home2 = os.path.join(tmp, "empty home race")
    worker = ("import sys,importlib.util;sp=importlib.util.spec_from_file_location('r',sys.argv[1]);"
              "m=importlib.util.module_from_spec(sp);sys.modules['r']=m;sp.loader.exec_module(m);"
              "L=m.Ledger(sys.argv[2]);"
              "bad=[i for i in range(15) if L.append('t',{'p':sys.argv[3],'i':i},'r') is None];"
              "sys.exit(1 if bad else 0)")
    procs = [subprocess.Popen([sys.executable, "-c", worker, os.path.join(HERE, "receipts.py"), home2, str(k)])
             for k in range(4)]
    if any(pr.wait(timeout=120) != 0 for pr in procs):
        fail("a process lost receipts on a first-run race")
    final = receipts.Ledger(home2)
    code, msg, _h = final.verify()
    if code != 0 or "60 receipts" not in msg:
        fail(f"4 processes x 15 appends on a fresh folder: {msg}")
    check("first-run race: 4 processes, one key, 60 receipts, chain holds")

    # 8h. torn last line (crash mid-write of the announced receipt) is recovered; a torn line with no announcement is BROKEN
    ctx, log = fresh()
    home = os.path.dirname(log)
    led = receipts.get()
    ap = os.path.join(home, "receipts.anchor")
    led._save_anchor(led._count, led._head, led._count + 1, "e" * 64)  # announced
    with open(log, "ab") as fh:
        fh.write(b'{"seq": 4, "tool": "term')  # torn
    again = receipts.Ledger(home)
    if again.verify()[0] != 0 or again.append("terminal", {"command": "id"}, "u") is None:
        fail("announced torn line not recovered")
    ctx, log = fresh()
    home = os.path.dirname(log)
    with open(log, "ab") as fh:
        fh.write(b'{"seq": 4, "tool": "term')  # torn, never announced
    if receipts.Ledger(home).verify()[0] != 1:
        fail("unannounced torn line accepted")
    check("torn last line: recovered when announced, BROKEN when not")

    # 8i. an extra unauthenticated field on a receipt is not accepted; odd results still get a receipt
    ctx, log = fresh()
    ln = lines_of(log)
    r0 = json.loads(ln[0])
    r0["note"] = "added without the key"
    ln[0] = json.dumps(r0, sort_keys=True)
    write(log, ln)
    if receipts.get().verify()[0] != 1:
        fail("unauthenticated extra field accepted")
    ctx, log = fresh()
    cyc = {}
    cyc["self"] = cyc
    for res in ("lone \ud800 surrogate", object(), 12345):
        ctx.hooks["post_tool_call"](tool_name="t", args={"k": 1}, result=res, task_id="x")
    ctx.hooks["post_tool_call"](tool_name="t", args=cyc, result="ok", task_id="x")
    if len(lines_of(log)) != 7 or receipts.get().verify()[0] != 0:
        fail(f"odd results/args did not each get a receipt: {len(lines_of(log))}")
    check("extra field rejected; surrogate / object / cyclic args still get a receipt")

    # 8j. a transient failure writing the anchor (another program holding the file on Windows) is NOT a rollback
    ctx, log = fresh()
    led = receipts.get()
    real_replace = os.replace
    calls = {"n": 0}

    def flaky(src, dst):
        calls["n"] += 1
        if dst.endswith("receipts.anchor") and calls["n"] % 3 != 0:
            raise PermissionError("simulated: file in use")
        return real_replace(src, dst)

    receipts.os.replace = flaky
    try:
        refused = [i for i in range(20) if ctx.hooks["post_tool_call"](tool_name="t", args={"i": i}, result="r") or False]
        missing = 0
        for i in range(20):
            if led.append("t", {"j": i}, "r") is None:
                missing += 1
    finally:
        receipts.os.replace = real_replace
    if missing or led.verify()[0] != 0:
        fail(f"transient anchor-write failure was treated as a rollback ({missing} refused): {led.verify()[1]}")
    # and a promote that fails for good (write error after the line landed) is picked up by the next check
    ctx, log = fresh()
    led = receipts.get()
    orig = led._save_anchor
    state = {"fail_next_promote": True}

    def save(count, head, pc=None, ph=None):
        if pc is None and state["fail_next_promote"] and count > 0:
            state["fail_next_promote"] = False
            raise PermissionError("simulated: promote write failed")
        return orig(count, head, pc, ph)

    led._save_anchor = save
    r1 = led.append("t", {"k": 1}, "r")
    r2 = led.append("t", {"k": 2}, "r")
    led._save_anchor = orig
    if r1 is None or r2 is None or led.verify()[0] != 0:
        fail("a failed promote write made later receipts get refused")
    # replay after a failed promote: an older anchor whose pending fields match, but the log lacks the pending record
    ctx, log = fresh()
    led = receipts.get()
    home = os.path.dirname(log)
    ap = os.path.join(home, "receipts.anchor")
    led.append("t", {"k": 1}, "r")  # receipt 4, promoted
    led.append("t", {"k": 2}, "r")  # receipt 5, promoted
    orig = led._save_anchor
    def failing(count, head, pc=None, ph=None):
        if pc is None:
            raise PermissionError("simulated: promote write failed")
        return orig(count, head, pc, ph)
    led._save_anchor = failing
    led.append("t", {"k": 3}, "r")  # receipt 6 lands, promote fails: the anchor on disk is (5, pending 6)
    led._save_anchor = orig
    recs_now = [json.loads(x) for x in lines_of(log)]
    if len(recs_now) != 6:
        fail("setup: expected 6 receipts")
    # attacker (no key) truncates the log to 5 receipts and keeps the on-disk anchor (5, pending 6, pending_head matches the
    # removed receipt); our process knows the pending record should exist
    write(log, lines_of(log)[:5])
    if led.verify()[0] != 1 or "pending receipt missing" not in led.verify()[1]:
        fail(f"replay after a failed promote accepted without the pending record: {led.verify()}")
    check("transient anchor-write failure retried; failed promote is not a rollback")

    # 8k. seal limit, shown honestly: the seal is unkeyed, so rewriting file AND seal verifies
    f2 = os.path.join(tmp, "forge me.md")
    with open(f2, "w", encoding="utf-8") as fh:
        fh.write("original\n")
    baton.core.seal(f2, "selftest")
    with open(f2, "w", encoding="utf-8") as fh:
        fh.write("forged\n")
    if baton.core.verify(f2)[0] != 1:
        fail("a changed file with the old seal must break")
    import hashlib as _hl
    sp = f2 + ".seal.json"
    rec = json.load(open(sp, encoding="utf-8"))
    rec["sha256"] = _hl.sha256(open(f2, "rb").read()).hexdigest()
    json.dump(rec, open(sp, "w", encoding="utf-8"))
    if baton.core.verify(f2)[0] != 0:
        fail("limit demo expected the doubly rewritten seal to verify")
    check("seal limit shown: rewriting file and seal verifies (documented, unkeyed by design)")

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

    # 10b. seal hardening: no silent re-seal, no symlinks, the agent tool can never replace
    f3 = os.path.join(tmp, "reseal.md")
    with open(f3, "w", encoding="utf-8") as fh:
        fh.write("one" + chr(10))
    if baton.core.seal(f3, "a")[0] != 0:
        fail("first seal refused")
    with open(f3, "w", encoding="utf-8") as fh:
        fh.write("two" + chr(10))
    if baton.core.seal(f3, "a")[0] != 2:
        fail("an existing seal was silently overwritten")
    if baton.core.verify(f3)[0] != 1:
        fail("a refused re-seal must leave the old seal in place")
    tool_out = json.loads(baton._tool({"action": "seal", "path": f3, "author": "agent", "replace": True}))
    if tool_out["code"] != 2:
        fail("the agent tool replaced a seal")
    ctx0 = FakeCtx()
    baton.register(ctx0)
    msg = ctx0.commands["baton"]('seal "' + f3 + '" --replace')
    if not msg.startswith("SEALED") or baton.core.verify(f3)[0] != 0:
        fail(f"a typed --replace did not re-seal: {msg}")
    link = os.path.join(tmp, "link.md")
    try:
        os.symlink(f3, link)
        linked = True
    except (OSError, NotImplementedError, AttributeError):
        linked = False  # no symlink right on this machine
    if linked and baton.core.seal(link, "a", replace=True)[0] != 2:
        fail("a symlinked file was sealed")
    check("seal: no silent overwrite, no symlink, agent tool cannot replace, typed --replace can")

    # 10c. key fingerprint pin: a swapped key with the old pin left in place fails closed
    c9, lp9 = fresh()
    home9 = os.path.dirname(lp9)
    pin9 = os.path.join(os.path.dirname(home9), "." + os.path.basename(home9) + ".keypin")
    if not os.path.isfile(pin9):
        fail("no key pin written")
    with open(os.path.join(home9, "receipts.key"), "wb") as fh:
        fh.write(os.urandom(32))
    receipts.reset(home9)
    if receipts.verify_chain()[0] != 1 or "pin" not in receipts.verify_chain()[1]:
        fail(f"swapped key not caught by the pin: {receipts.verify_chain()}")
    check("key pin: swapped key caught")

    # 10d. key file permissions and links: POSIX only (Windows has no owner or mode bits to check)
    SKIPPED = []
    if hasattr(os, "getuid"):
        c8, lp8 = fresh()
        kp8 = os.path.join(os.path.dirname(lp8), "receipts.key")
        os.chmod(kp8, 0o644)
        receipts.reset(os.path.dirname(lp8))
        v = receipts.verify_chain()
        if v[0] != 1 or "readable" not in v[1]:
            fail(f"a group/other-readable key was not refused: {v}")
        os.chmod(kp8, 0o600)
        keep = open(kp8, "rb").read()
        real8 = kp8 + ".real"
        os.rename(kp8, real8)
        os.symlink(real8, kp8)
        receipts.reset(os.path.dirname(lp8))
        v = receipts.verify_chain()
        if v[0] != 1 or "link" not in v[1]:
            fail(f"a symlinked key was not refused: {v}")
        check("key file: loose permissions and a symlink are REFUSED (POSIX)")
        # wrong owner needs root to set up (chown to another uid)
        if os.getuid() == 0:
            os.remove(kp8)
            os.rename(real8, kp8)
            os.chown(kp8, 65534, 65534)
            receipts.reset(os.path.dirname(lp8))
            v = receipts.verify_chain()
            if v[0] != 1:
                fail(f"a key owned by another account was not refused: {v}")
            check("key file: wrong owner REFUSED (root only)")
        else:
            SKIPPED.append("wrong-owner key (needs root to chown)")
    else:
        SKIPPED.append("key permission, symlink and owner checks (POSIX only; run on the VM)")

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
for _s in SKIPPED:
    print("SKIPPED: " + _s)

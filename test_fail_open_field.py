"""Ways verify once said SEAL HOLDS, or the guard let a read through, when it should refuse."""
import importlib.util
import os
import pathlib
import shutil
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("seal_plugin", HERE / "__init__.py")
plugin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plugin)
core = plugin.core

tmp = tempfile.mkdtemp()
try:
    os.chdir(tmp)
    for name in ("f.md", "a --host b", "a b"):
        pathlib.Path(name).write_text("one\n")
        assert core.seal(name, "test")[0] == 0

    # 1. A signers argument that is empty must not mean "no signature required".
    for empty in ("", "   "):
        assert core.verify("f.md", signers=empty)[0] == 2, "empty signers accepted by verify"
    assert plugin.run("verify", "f.md", signers="")["holds"] is False, "empty signers accepted by tool"
    assert "HOLDS" not in plugin._slash('verify f.md --signers ""'), "empty signers accepted by slash"

    # 2. Text after a quoted path must never be dropped in silence on verify.
    for tail in ("--signer k", "--signers=k", "k"):
        assert "HOLDS" not in plugin._slash(f'verify "f.md" {tail}'), f"dropped tail {tail!r}"

    # 3. A flag-like string inside a quoted path is part of the path.
    pathlib.Path("a --host b").write_text("changed\n")
    out = plugin._slash('verify "a --host b"')
    assert "SEAL BROKEN: a --host b" in out, out

    # 4. With signers configured, a guard that cannot judge a sealed file blocks it.
    args = {"path": os.path.join(tmp, "f.md")}
    for value in (os.path.join(tmp, "missing"), ""):
        os.environ[plugin.GUARD_SIGNERS_ENV] = value
        got = plugin._guard(tool_name="read_file", args=args)
        assert got and got["action"] == "block", f"guard let a read through with signers={value!r}"
    os.environ.pop(plugin.GUARD_SIGNERS_ENV)
    assert plugin._guard(tool_name="read_file", args=args) is None, "unsigned guard blocked a good file"

    # Controls: the ordinary forms still work.
    assert "SEAL HOLDS" in plugin._slash('verify "f.md"')
    assert "SEAL HOLDS" in plugin._slash("verify f.md")
    print("PASS test_fail_open_field")
finally:
    os.chdir(HERE)
    shutil.rmtree(tmp)

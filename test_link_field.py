"""A symlink must not make seal write over another file, or let the guard miss a tampered one."""
import importlib.util
import os
import pathlib
import shutil
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("seal_plugin", HERE / "__init__.py")
plugin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plugin)
core = plugin.core

tmp = tempfile.mkdtemp()
try:
    os.chdir(tmp)
    pathlib.Path("victim").write_text("keep\n")
    pathlib.Path("b.md").write_text("b\n")
    try:
        os.symlink("victim", "b.md.seal.json")
    except OSError:
        print("SKIP test_link_field: this machine cannot create symlinks")
        sys.exit(0)
    code = core.seal("b.md", "test")[0]
    assert code == 2 and pathlib.Path("victim").read_text() == "keep\n", "seal wrote through a link"

    pathlib.Path("f.md").write_text("one\n")
    assert core.seal("f.md", "test")[0] == 0
    pathlib.Path("f.md").write_text("two\n")
    os.symlink("f.md", "alias.md")
    got = plugin._guard(tool_name="read_file", args={"path": os.path.join(tmp, "alias.md")})
    assert got and got["action"] == "block", "guard let a linked copy of a tampered file through"
    print("PASS test_link_field")
finally:
    os.chdir(HERE)
    shutil.rmtree(tmp, ignore_errors=True)

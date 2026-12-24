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
    # A junk seal beside the link must not stop the target from being judged.
    pathlib.Path("alias.md.seal.json").write_text("junk")
    got = plugin._guard(tool_name="read_file", args={"path": os.path.join(tmp, "alias.md")})
    assert got and got["action"] == "block", "junk seal beside a link let a tampered file through"

    # A hard link at the seal path must not be written into.
    pathlib.Path("other").write_text("keep\n")
    pathlib.Path("h.md").write_text("h\n")
    os.link("other", "h.md.seal.json")
    assert core.seal("h.md", "test")[0] == 0
    assert pathlib.Path("other").read_text() == "keep\n", "seal wrote into a hard-linked file"
    assert core.verify("h.md")[0] == 0
    assert not [n for n in os.listdir() if n.startswith(".seal-")], "temporary file left behind"

    # A bad seal on a link in the middle of a chain is not skipped.
    pathlib.Path("end.md").write_text("end\n")
    os.symlink("end.md", "mid.md")
    os.symlink("mid.md", "top.md")
    assert core.seal("mid.md", "test")[0] == 0
    pathlib.Path("end.md").write_text("changed\n")
    got = plugin._guard(tool_name="read_file", args={"path": "top.md"})
    assert got and got["action"] == "block", "a broken seal in the middle of a chain was skipped"

    # The guard answers, and does not crash, on a path that cannot be resolved.
    assert plugin._guard(tool_name="read_file", args={"path": "bad\0name"}) is None
    assert plugin._guard(tool_name="read_file", args={"path": "~a\0b/x"}) is None

    # Sealing again keeps the mode, and a seal path that is a folder is refused.
    if os.name == "posix":
        os.chmod("h.md.seal.json", 0o600)
        assert core.seal("h.md", "test")[0] == 0
        assert os.stat("h.md.seal.json").st_mode & 0o777 == 0o600, "resealing changed the seal's mode"
        os.makedirs("far/deep")
        os.symlink("far/deep", "sub")
        pathlib.Path("far/n.md").write_text("n\n")
        assert core.seal("sub/../n.md", "test")[0] == 0 and core.verify("far/n.md")[0] == 0
    pathlib.Path("d.md").write_text("d\n")
    os.mkdir("d.md.seal.json")
    assert core.seal("d.md", "test")[0] == 2

    if os.path.isdir("/dev/shm") and os.stat("/dev/shm").st_dev != os.stat(tmp).st_dev:
        shm = tempfile.mkdtemp(dir="/dev/shm")  # a link to another filesystem, then back out with ..
        try:
            os.mkdir(os.path.join(shm, "deep"))
            pathlib.Path(shm, "x.md").write_text("x\n")
            os.symlink(os.path.join(shm, "deep"), "other_fs")
            assert core.seal("other_fs/../x.md", "test")[0] == 0, "sealing across filesystems failed"
        finally:
            shutil.rmtree(shm, ignore_errors=True)

    if sys.platform.startswith("linux"):  # only here can the current folder be removed
        os.makedirs("gone")
        pathlib.Path("near.md").write_text("one\n")
        core.seal("near.md", "test")
        pathlib.Path("near.md").write_text("two\n")
        os.chdir("gone")
        os.rmdir(os.path.join(tmp, "gone"))
        got = plugin._guard(tool_name="read_file", args={"path": os.path.join(tmp, "near.md")})
        assert got and got["action"] == "block", "guard failed with the current folder removed"
        assert plugin._guard(tool_name="read_file", args={"path": "x.md"}) is None
    print("PASS test_link_field")
finally:
    os.chdir(HERE)
    shutil.rmtree(tmp, ignore_errors=True)

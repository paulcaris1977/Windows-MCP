import os
import shutil
import uuid
from pathlib import Path

import pytest

from windows_mcp.filesystem import service
from windows_mcp.filesystem.service import (
    read_file,
    write_file,
    copy_path,
    move_path,
    delete_path,
    list_directory,
    search_files,
    get_file_info,
)


_REAL_RECYCLE = service._recycle


@pytest.fixture(autouse=True)
def fake_bin(tmp_path, monkeypatch):
    """Replace the Windows Recycle Bin with a temporary folder: no test touches the real one.

    Permanent deletion helpers are made to fail, so any code path that still
    deletes outright is caught.
    """
    bin_dir = tmp_path / "_recycle_bin"
    bin_dir.mkdir()
    recycled: list[Path] = []

    def fake_recycle(path):
        path = Path(path)
        shutil.move(str(path), str(bin_dir / f"{uuid.uuid4().hex}_{path.name}"))
        recycled.append(path)

    def forbidden(*args, **kwargs):
        raise AssertionError("permanent deletion called")

    monkeypatch.setattr(service, "_recycle", fake_recycle)
    monkeypatch.setattr(service.shutil, "rmtree", forbidden)
    return recycled


class TestReadFile:
    def test_read_entire_file(self, tmp_path):
        f = tmp_path / "hello.txt"
        f.write_text("hello world", encoding="utf-8")
        result = read_file(str(f))
        assert "hello world" in result

    def test_read_with_offset_and_limit(self, tmp_path):
        f = tmp_path / "lines.txt"
        f.write_text("line1\nline2\nline3\nline4\n", encoding="utf-8")
        result = read_file(str(f), offset=2, limit=2)
        assert "line2" in result
        assert "line3" in result
        assert "line4" not in result

    def test_read_nonexistent(self, tmp_path):
        result = read_file(str(tmp_path / "nope.txt"))
        assert "Error: File not found" in result

    def test_read_directory_path(self, tmp_path):
        result = read_file(str(tmp_path))
        assert "Error: Path is not a file" in result


class TestWriteFile:
    def test_write_new_file(self, tmp_path):
        f = tmp_path / "out.txt"
        result = write_file(str(f), "content")
        assert "Written to" in result
        assert f.read_text(encoding="utf-8") == "content"

    def test_append_to_file(self, tmp_path):
        f = tmp_path / "out.txt"
        f.write_text("first", encoding="utf-8")
        write_file(str(f), " second", append=True)
        assert f.read_text(encoding="utf-8") == "first second"

    def test_creates_parent_dirs(self, tmp_path):
        f = tmp_path / "a" / "b" / "c.txt"
        result = write_file(str(f), "deep")
        assert "Written to" in result
        assert f.read_text(encoding="utf-8") == "deep"


class TestCopyPath:
    def test_copy_file(self, tmp_path):
        src = tmp_path / "src.txt"
        src.write_text("data", encoding="utf-8")
        dst = tmp_path / "dst.txt"
        result = copy_path(str(src), str(dst))
        assert "Copied file" in result
        assert dst.read_text(encoding="utf-8") == "data"

    def test_copy_directory(self, tmp_path):
        src = tmp_path / "srcdir"
        src.mkdir()
        (src / "file.txt").write_text("inside", encoding="utf-8")
        dst = tmp_path / "dstdir"
        result = copy_path(str(src), str(dst))
        assert "Copied directory" in result
        assert (dst / "file.txt").read_text(encoding="utf-8") == "inside"

    def test_copy_source_not_found(self, tmp_path):
        result = copy_path(str(tmp_path / "nope"), str(tmp_path / "dst"))
        assert "Error: Source not found" in result

    def test_copy_destination_exists_no_overwrite(self, tmp_path):
        src = tmp_path / "src.txt"
        src.write_text("data", encoding="utf-8")
        dst = tmp_path / "dst.txt"
        dst.write_text("existing", encoding="utf-8")
        result = copy_path(str(src), str(dst))
        assert "Error: Destination already exists" in result

    def test_copy_destination_exists_overwrite(self, tmp_path):
        src = tmp_path / "src.txt"
        src.write_text("new", encoding="utf-8")
        dst = tmp_path / "dst.txt"
        dst.write_text("old", encoding="utf-8")
        result = copy_path(str(src), str(dst), overwrite=True)
        assert "Copied file" in result
        assert dst.read_text(encoding="utf-8") == "new"


class TestMovePath:
    def test_move_file(self, tmp_path):
        src = tmp_path / "src.txt"
        src.write_text("data", encoding="utf-8")
        dst = tmp_path / "dst.txt"
        result = move_path(str(src), str(dst))
        assert "Moved" in result
        assert not src.exists()
        assert dst.read_text(encoding="utf-8") == "data"

    def test_move_source_not_found(self, tmp_path):
        result = move_path(str(tmp_path / "nope"), str(tmp_path / "dst"))
        assert "Error: Source not found" in result

    def test_move_destination_exists_no_overwrite(self, tmp_path):
        src = tmp_path / "src.txt"
        src.write_text("data", encoding="utf-8")
        dst = tmp_path / "dst.txt"
        dst.write_text("existing", encoding="utf-8")
        result = move_path(str(src), str(dst))
        assert "Error: Destination already exists" in result


class TestDeletePath:
    def test_delete_file(self, tmp_path):
        f = tmp_path / "del.txt"
        f.write_text("bye", encoding="utf-8")
        result = delete_path(str(f))
        assert "Deleted file" in result
        assert not f.exists()

    def test_delete_empty_dir(self, tmp_path):
        d = tmp_path / "emptydir"
        d.mkdir()
        result = delete_path(str(d))
        assert "Deleted directory" in result
        assert not d.exists()

    def test_delete_nonempty_dir_without_recursive(self, tmp_path):
        d = tmp_path / "fulldir"
        d.mkdir()
        (d / "file.txt").write_text("x", encoding="utf-8")
        result = delete_path(str(d), recursive=False)
        assert "Error: Directory is not empty" in result
        assert d.exists()

    def test_delete_nonempty_dir_recursive(self, tmp_path):
        d = tmp_path / "fulldir"
        d.mkdir()
        (d / "file.txt").write_text("x", encoding="utf-8")
        result = delete_path(str(d), recursive=True)
        assert "Deleted directory" in result
        assert not d.exists()

    def test_delete_not_found(self, tmp_path):
        result = delete_path(str(tmp_path / "ghost"))
        assert "Error: Path not found" in result


class TestListDirectory:
    def test_list_basic(self, tmp_path):
        (tmp_path / "a.txt").write_text("a", encoding="utf-8")
        (tmp_path / "b.txt").write_text("b", encoding="utf-8")
        result = list_directory(str(tmp_path))
        assert "a.txt" in result
        assert "b.txt" in result

    def test_list_with_pattern(self, tmp_path):
        (tmp_path / "hello.py").write_text("x", encoding="utf-8")
        (tmp_path / "hello.txt").write_text("x", encoding="utf-8")
        result = list_directory(str(tmp_path), pattern="*.py")
        assert "hello.py" in result
        assert "hello.txt" not in result

    def test_list_hides_hidden_by_default(self, tmp_path):
        (tmp_path / ".hidden").write_text("x", encoding="utf-8")
        (tmp_path / "visible").write_text("x", encoding="utf-8")
        result = list_directory(str(tmp_path))
        assert ".hidden" not in result
        assert "visible" in result

    def test_list_shows_hidden_when_enabled(self, tmp_path):
        (tmp_path / ".hidden").write_text("x", encoding="utf-8")
        result = list_directory(str(tmp_path), show_hidden=True)
        assert ".hidden" in result

    def test_list_empty(self, tmp_path):
        result = list_directory(str(tmp_path))
        assert "empty" in result.lower()

    def test_list_not_found(self, tmp_path):
        result = list_directory(str(tmp_path / "nope"))
        assert "Error: Directory not found" in result

    def test_dirs_listed_before_files(self, tmp_path):
        (tmp_path / "z_file.txt").write_text("x", encoding="utf-8")
        (tmp_path / "a_dir").mkdir()
        result = list_directory(str(tmp_path))
        dir_pos = result.index("a_dir")
        file_pos = result.index("z_file.txt")
        assert dir_pos < file_pos


class TestSearchFiles:
    def test_search_basic(self, tmp_path):
        (tmp_path / "a.py").write_text("x", encoding="utf-8")
        (tmp_path / "b.txt").write_text("x", encoding="utf-8")
        result = search_files(str(tmp_path), "*.py")
        assert "a.py" in result
        assert "b.txt" not in result

    def test_search_recursive(self, tmp_path):
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "deep.py").write_text("x", encoding="utf-8")
        result = search_files(str(tmp_path), "*.py", recursive=True)
        assert "deep.py" in result

    def test_search_no_matches(self, tmp_path):
        result = search_files(str(tmp_path), "*.xyz")
        assert "No matches found" in result

    def test_search_path_not_found(self, tmp_path):
        result = search_files(str(tmp_path / "nope"), "*.py")
        assert "Error: Search path not found" in result


class TestGetFileInfo:
    def test_file_info(self, tmp_path):
        f = tmp_path / "info.txt"
        f.write_text("hello", encoding="utf-8")
        result = get_file_info(str(f))
        assert "Type: File" in result
        assert "Extension: .txt" in result
        assert "5" in result  # 5 bytes

    def test_dir_info(self, tmp_path):
        d = tmp_path / "mydir"
        d.mkdir()
        (d / "child.txt").write_text("x", encoding="utf-8")
        result = get_file_info(str(d))
        assert "Type: Directory" in result
        assert "1 files" in result

    def test_not_found(self, tmp_path):
        result = get_file_info(str(tmp_path / "nope"))
        assert "Error: Path not found" in result


class TestRecycleBin:
    """Lot 4: deletions and overwrites go through the Recycle Bin."""

    def test_delete_file_is_recycled(self, tmp_path, fake_bin):
        f = tmp_path / "del.txt"
        f.write_text("bye", encoding="utf-8")
        result = delete_path(str(f))
        assert fake_bin == [f.resolve()]
        assert "Recycle Bin" in result
        assert "recoverable" in result

    def test_delete_directory_recursive_is_recycled(self, tmp_path, fake_bin):
        d = tmp_path / "fulldir"
        d.mkdir()
        (d / "file.txt").write_text("x", encoding="utf-8")
        result = delete_path(str(d), recursive=True)
        assert fake_bin == [d.resolve()]
        assert "Recycle Bin" in result

    def test_nonempty_dir_without_recursive_is_not_recycled(self, tmp_path, fake_bin):
        d = tmp_path / "fulldir"
        d.mkdir()
        (d / "file.txt").write_text("x", encoding="utf-8")
        delete_path(str(d))
        assert fake_bin == []

    def test_copy_overwrite_file_recycles_old_destination(self, tmp_path, fake_bin):
        src = tmp_path / "src.txt"
        src.write_text("new", encoding="utf-8")
        dst = tmp_path / "dst.txt"
        dst.write_text("old", encoding="utf-8")
        result = copy_path(str(src), str(dst), overwrite=True)
        assert fake_bin == [dst.resolve()]
        assert dst.read_text(encoding="utf-8") == "new"
        assert "Recycle Bin" in result

    def test_copy_overwrite_directory_recycles_old_destination(self, tmp_path, fake_bin):
        src = tmp_path / "srcdir"
        src.mkdir()
        (src / "a.txt").write_text("new", encoding="utf-8")
        dst = tmp_path / "dstdir"
        dst.mkdir()
        (dst / "old.txt").write_text("old", encoding="utf-8")
        copy_path(str(src), str(dst), overwrite=True)
        assert fake_bin == [dst.resolve()]
        assert (dst / "a.txt").exists()
        assert not (dst / "old.txt").exists()

    def test_copy_without_existing_destination_recycles_nothing(self, tmp_path, fake_bin):
        src = tmp_path / "src.txt"
        src.write_text("data", encoding="utf-8")
        result = copy_path(str(src), str(tmp_path / "dst.txt"), overwrite=True)
        assert fake_bin == []
        assert "Recycle Bin" not in result

    def test_move_overwrite_recycles_old_destination(self, tmp_path, fake_bin):
        src = tmp_path / "src.txt"
        src.write_text("new", encoding="utf-8")
        dst = tmp_path / "dst.txt"
        dst.write_text("old", encoding="utf-8")
        result = move_path(str(src), str(dst), overwrite=True)
        assert fake_bin == [dst.resolve()]
        assert dst.read_text(encoding="utf-8") == "new"
        assert not src.exists()
        assert "Recycle Bin" in result

    def test_move_overwrite_directory_recycles_old_destination(self, tmp_path, fake_bin):
        src = tmp_path / "srcdir"
        src.mkdir()
        dst = tmp_path / "dstdir"
        dst.mkdir()
        move_path(str(src), str(dst), overwrite=True)
        assert fake_bin == [dst.resolve()]

    @pytest.mark.parametrize("func", [copy_path, move_path])
    def test_same_source_and_destination_is_refused(self, tmp_path, fake_bin, func):
        f = tmp_path / "same.txt"
        f.write_text("keep", encoding="utf-8")
        result = func(str(f), str(f), overwrite=True)
        assert "same" in result
        assert fake_bin == []
        assert f.read_text(encoding="utf-8") == "keep"

    def test_recycle_failure_deletes_nothing(self, tmp_path, monkeypatch):
        def refuse(path):
            raise service.RecycleError("refused")

        monkeypatch.setattr(service, "_recycle", refuse)
        f = tmp_path / "keep.txt"
        f.write_text("x", encoding="utf-8")
        result = delete_path(str(f))
        assert result.startswith("Error: nothing was deleted")
        assert f.exists()

    @pytest.mark.parametrize("func", [copy_path, move_path])
    def test_recycle_failure_keeps_destination(self, tmp_path, monkeypatch, func):
        def refuse(path):
            raise service.RecycleError("refused")

        monkeypatch.setattr(service, "_recycle", refuse)
        src = tmp_path / "src.txt"
        src.write_text("new", encoding="utf-8")
        dst = tmp_path / "dst.txt"
        dst.write_text("old", encoding="utf-8")
        result = func(str(src), str(dst), overwrite=True)
        assert result.startswith("Error: destination not replaced")
        assert dst.read_text(encoding="utf-8") == "old"
        assert src.exists()

    def test_junction_is_removed_and_target_kept(self, tmp_path, fake_bin):
        import _winapi

        target = tmp_path / "real"
        target.mkdir()
        (target / "precious.txt").write_text("keep", encoding="utf-8")
        link = tmp_path / "link"
        _winapi.CreateJunction(str(target), str(link))
        result = delete_path(str(link), recursive=True)
        assert "Removed link" in result
        assert not os.path.lexists(link)
        assert (target / "precious.txt").read_text(encoding="utf-8") == "keep"
        assert fake_bin == []


class TestRecycleFunction:
    """_recycle itself, with SHFileOperation simulated (the real Recycle Bin is never used)."""

    @pytest.fixture
    def shell_calls(self, monkeypatch):
        from win32com.shell import shell

        calls = []
        state = {"result": (0, False), "delete": True}

        def fake(op):
            calls.append(op)
            if state["delete"]:
                target = Path(op[2].rstrip("\0"))
                if target.is_dir():
                    target.rmdir()
                else:
                    target.unlink()
            return state["result"]

        monkeypatch.setattr(shell, "SHFileOperation", fake)
        monkeypatch.setattr(service, "_is_network_path", lambda p: False)
        return calls, state

    @pytest.fixture
    def real_recycle(self):
        # The real _recycle, captured before the autouse fake; SHFileOperation is faked instead.
        return _REAL_RECYCLE

    def test_flags_and_full_path(self, tmp_path, shell_calls, real_recycle):
        from win32com.shell import shellcon

        calls, _ = shell_calls
        f = tmp_path / "a.txt"
        f.write_text("x", encoding="utf-8")
        real_recycle(f)
        (hwnd, op, pfrom, pto, flags) = calls[0]
        assert op == shellcon.FO_DELETE
        assert pfrom == str(f.resolve()) + "\0"
        assert os.path.isabs(pfrom.rstrip("\0"))
        assert flags & shellcon.FOF_ALLOWUNDO
        assert flags & shellcon.FOF_WANTNUKEWARNING

    def test_nonzero_result_raises(self, tmp_path, shell_calls, real_recycle):
        _, state = shell_calls
        state.update(result=(0x78, False), delete=False)
        f = tmp_path / "a.txt"
        f.write_text("x", encoding="utf-8")
        with pytest.raises(service.RecycleError):
            real_recycle(f)
        assert f.exists()

    def test_cancelled_raises(self, tmp_path, shell_calls, real_recycle):
        _, state = shell_calls
        state.update(result=(0, True), delete=False)
        f = tmp_path / "a.txt"
        f.write_text("x", encoding="utf-8")
        with pytest.raises(service.RecycleError, match="cancelled"):
            real_recycle(f)

    def test_success_reported_but_file_still_there_raises(
        self, tmp_path, shell_calls, real_recycle
    ):
        _, state = shell_calls
        state.update(result=(0, False), delete=False)
        f = tmp_path / "a.txt"
        f.write_text("x", encoding="utf-8")
        with pytest.raises(service.RecycleError):
            real_recycle(f)

    def test_network_path_refused_before_any_call(self, monkeypatch, shell_calls, real_recycle):
        calls, _ = shell_calls
        monkeypatch.setattr(service, "_is_network_path", lambda p: True)
        with pytest.raises(service.RecycleError, match="network"):
            real_recycle(Path(r"\\server\share\file.txt"))
        assert calls == []


class TestIsNetworkPath:
    def test_unc_path(self):
        assert service._is_network_path(Path(r"\\server\share\file.txt"))

    def test_remote_drive(self, monkeypatch):
        import win32file

        monkeypatch.setattr(win32file, "GetDriveType", lambda root: win32file.DRIVE_REMOTE)
        assert service._is_network_path(Path(r"Z:\folder\file.txt"))

    def test_local_drive(self, monkeypatch):
        import win32file

        monkeypatch.setattr(win32file, "GetDriveType", lambda root: win32file.DRIVE_FIXED)
        assert not service._is_network_path(Path(r"C:\Users\file.txt"))

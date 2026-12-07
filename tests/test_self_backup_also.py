from __future__ import annotations

import importlib.util
import os
import sqlite3
import tarfile
import time
from pathlib import Path
from types import ModuleType

import pytest
from test_settings_power_backup import _backup

TOOL = Path(__file__).resolve().parents[1] / "tools" / "app-backup" / "app_backup.py"


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("app_backup", TOOL)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _names(archive: Path) -> list[str]:
    with tarfile.open(archive) as tar:
        return tar.getnames()


def _with_also(tmp_path: Path):
    other = tmp_path / "apps" / "home.tar.gz"
    other.parent.mkdir()
    other.write_bytes(b"archive")
    return other, _backup(tmp_path, also=[{"name": "Home", "file": str(other)}])


def test_the_other_app_is_in_the_backup_on_this_machine(tmp_path: Path) -> None:
    _other, p = _with_also(tmp_path)
    archive, files, _size = p.backup()
    with tarfile.open(archive) as tar:
        assert tar.extractfile("also/home.tar.gz").read() == b"archive"  # type: ignore[union-attr]
    assert files == len(_names(archive))
    assert [(h.name, h.ok) for h in p.health()][-1] == ("Home backup", True)
    assert "Home is in it too" in p._also_text()


def test_the_other_app_never_goes_to_telegram(tmp_path: Path) -> None:
    _other, p = _with_also(tmp_path)
    sent: list[str] = []
    p.notifier.send_document = lambda _c, path, **_k: sent.extend(_names(Path(path))) or True
    assert p.send_copy(1) == (True, "")
    assert sent and not [n for n in sent if n.startswith("also")]


def test_a_missing_or_old_app_backup_is_reported_and_ours_is_still_made(tmp_path: Path) -> None:
    other, p = _with_also(tmp_path)
    os.utime(other, (time.time() - 5 * 86400,) * 2)
    assert p.health()[-1].ok is False and "5 days old" in p.health()[-1].detail
    other.unlink()
    archive, _files, _size = p.backup()
    assert "config/config.yaml" in _names(archive)
    assert p.health()[-1].ok is False and "missing" in p.health()[-1].detail
    assert "missing" in p._also_text()


def test_a_wrong_entry_is_skipped(tmp_path: Path) -> None:
    p = _backup(tmp_path, also=["x", {"name": "no file"}])
    p.backup()
    assert len(p.health()) == 1


def _app(tmp_path: Path) -> Path:
    app = tmp_path / "app"
    (app / ".storage").mkdir(parents=True)
    (app / ".storage" / "devices").write_text("{}", encoding="utf-8")
    (app / "app.log").write_text("noise", encoding="utf-8")
    (app / "cache").mkdir()
    (app / "cache" / "big").write_text("x", encoding="utf-8")
    return app


def test_tool_packs_a_running_app(tool: ModuleType, tmp_path: Path) -> None:
    app = _app(tmp_path)
    live = sqlite3.connect(app / "history.db")
    live.execute("pragma journal_mode=wal")
    live.execute("create table t(x)")
    live.execute("insert into t values (42)")
    live.commit()
    target = tmp_path / "app.tar.gz"
    try:
        assert tool.main([str(app), str(target), "--skip", "cache"]) == 0
    finally:
        live.close()
    assert sorted(_names(target)) == ["app/.storage/devices", "app/history.db"]
    with tarfile.open(target) as tar:
        (tmp_path / "back.db").write_bytes(
            tar.extractfile("app/history.db").read())  # type: ignore[union-attr]
    back = sqlite3.connect(tmp_path / "back.db")
    assert back.execute("select x from t").fetchall() == [(42,)]
    back.close()
    assert sorted(f.name for f in tmp_path.iterdir()) == ["app", "app.tar.gz", "back.db"]


def test_tool_keeps_the_previous_archive_when_it_fails(
        tool: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    app = _app(tmp_path)
    target = tmp_path / "app.tar.gz"
    target.write_bytes(b"previous")

    def broken(_path: Path, _copy: Path) -> None:
        raise OSError("disk")

    monkeypatch.setattr(tool, "settled_copy", broken)
    assert tool.main([str(app), str(target)]) == 1
    assert target.read_bytes() == b"previous"
    assert "NOT made" in capsys.readouterr().err
    assert sorted(f.name for f in tmp_path.iterdir()) == ["app", "app.tar.gz"]
    assert tool.main([str(tmp_path / "nothing"), str(target)]) == 1

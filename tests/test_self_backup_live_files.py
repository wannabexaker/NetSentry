from __future__ import annotations

import json
import os
import sqlite3
import tarfile
import threading
import time
from pathlib import Path

import pytest

from netsentry.plugins import self_backup
from test_settings_power_backup import _backup


def _read(archive: Path, name: str) -> bytes:
    with tarfile.open(archive) as tar:
        return tar.extractfile(name).read()  # type: ignore[union-attr]


def test_a_file_rewritten_during_the_backup_does_not_break_it(tmp_path: Path) -> None:
    p = _backup(tmp_path)
    busy = tmp_path / "state" / "busy.json"
    busy.write_text("{}", encoding="utf-8")
    stop = threading.Event()

    def rewrite() -> None:
        n = 0
        while not stop.is_set():
            n += 1
            try:
                busy.write_text(json.dumps({"x": "y" * (200_000 if n % 2 else 10)}), "utf-8")
            except OSError:
                pass
            time.sleep(0.02)

    t = threading.Thread(target=rewrite)
    t.start()
    try:
        for _ in range(5):
            archive, _files, _size = p.backup()
            json.loads(_read(archive, "state/busy.json"))
    finally:
        stop.set()
        t.join()


def test_half_written_json_is_read_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "a.json"
    f.write_text('{"a": 1', encoding="utf-8")
    monkeypatch.setattr(self_backup.time, "sleep",
                        lambda _s: f.write_text('{"a": 1}', encoding="utf-8"))
    assert self_backup.read_settled(f) == b'{"a": 1}'


def test_json_that_is_really_broken_is_kept_as_it_is(tmp_path: Path) -> None:
    f = tmp_path / "a.json"
    f.write_text("{oops", encoding="utf-8")
    assert self_backup.read_settled(f, pause=0) == b"{oops"


def test_a_live_database_is_copied_whole(tmp_path: Path) -> None:
    p = _backup(tmp_path)
    db = tmp_path / "state" / "energy.db"
    live = sqlite3.connect(db)
    live.execute("pragma journal_mode=wal")
    live.execute("create table t(x)")
    live.execute("insert into t values (42)")
    live.commit()                                   # still in the -wal file
    try:
        archive, _files, _size = p.backup()
    finally:
        live.close()
    with tarfile.open(archive) as tar:
        assert not [n for n in tar.getnames() if n.endswith(("-wal", "-shm"))]
    back = tmp_path / "back.db"
    back.write_bytes(_read(archive, "state/energy.db"))
    con = sqlite3.connect(back)
    assert con.execute("select x from t").fetchall() == [(42,)]
    con.close()


def test_a_failed_backup_leaves_no_half_archive(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = _backup(tmp_path)
    out = tmp_path / "out"
    p.backup()
    old, fresh = out / "netsentry-old.tar.partial", out / "netsentry-new.tar.partial"
    old.write_bytes(b"x")
    fresh.write_bytes(b"x")
    os.utime(old, (time.time() - 2 * 86400,) * 2)

    def broken(_path: Path) -> bytes:
        raise OSError("disk")

    with monkeypatch.context() as m:
        m.setattr(self_backup, "read_settled", broken)
        with pytest.raises(OSError):
            p.backup()
    assert sorted(f.name for f in out.glob("*.partial")) == [fresh.name, old.name]

    p.backup()                                      # a good run clears the stale one
    assert [f.name for f in out.glob("*.partial")] == [fresh.name]

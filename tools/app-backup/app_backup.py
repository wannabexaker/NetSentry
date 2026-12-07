#!/usr/bin/env python3
"""Pack the settings folder of another app on this host into one archive.

NetSentry's self_backup plugin can carry such an archive inside its own weekly
backup (``also:`` in its config), without NetSentry itself being able to read
the app's folder. Run it as the user that can read that folder, from a timer;
see README.md beside this file.

SQLite databases are copied through SQLite, so the app keeps running. The
finished archive is read back, and only then replaces the previous one.
Python standard library only.
"""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
from pathlib import Path

SKIP = ("*.log", "*.log.*", "*.db-wal", "*.db-shm", "*.db-journal", "*.tmp", "__pycache__")
TRIES = 6
PAUSE_S = 0.5


def wanted(root: Path, skip: tuple[str, ...]):
    def fail(error: OSError) -> None:
        raise error                     # a folder that can't be read is not a backup

    for here, dirs, names in os.walk(root, onerror=fail):
        dirs[:] = sorted(d for d in dirs if not any(fnmatch.fnmatch(d, s) for s in skip))
        for name in sorted(names):
            path = Path(here, name)
            if not any(fnmatch.fnmatch(name, s) for s in skip) \
                    and path.is_file() and not path.is_symlink():
                yield path


def is_database(path: Path) -> bool:
    with path.open("rb") as f:
        return f.read(16) == b"SQLite format 3\0"


def settled_copy(path: Path, copy: Path) -> None:
    """Copy a file that may be rewritten right now; raises if it never settles."""
    if is_database(path):
        with contextlib.closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True,
                                                timeout=30)) as live, \
                contextlib.closing(sqlite3.connect(copy)) as out:
            live.backup(out)
            if out.execute("pragma quick_check").fetchone()[0] != "ok":
                raise RuntimeError(f"{path.name} is a damaged database")
        return
    for attempt in range(TRIES):
        if attempt:
            time.sleep(PAUSE_S)
        before = path.stat()
        shutil.copyfile(path, copy)
        after = path.stat()
        if (before.st_mtime_ns, before.st_size) == (after.st_mtime_ns, after.st_size) \
                and copy.stat().st_size == after.st_size:
            return
    raise RuntimeError(f"{path.name} keeps changing")


def check(archive: Path, files: int) -> None:
    found = 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            f = tar.extractfile(member)
            size = sum(len(b) for b in iter(lambda: f.read(1 << 20), b"")) if f else -1
            if size != member.size:
                raise RuntimeError(f"the archive is damaged at {member.name}")
            found += 1
    if found != files:
        raise RuntimeError(f"the archive holds {found} of {files} files")


def pack(folder: Path, target: Path, *, group: str | None = None,
         skip: tuple[str, ...] = ()) -> int:
    """Write ``target`` (tar.gz) from ``folder``; returns the number of files."""
    if not folder.is_dir():
        raise RuntimeError(f"{folder} is not a folder")
    partial = target.with_name(target.name + ".partial")
    files = 0
    try:
        partial.unlink(missing_ok=True)
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp, \
                os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            for path in wanted(folder, SKIP + skip):
                copy = Path(tmp, "copy")
                copy.unlink(missing_ok=True)
                try:
                    info = tar.gettarinfo(
                        path, arcname=f"{folder.name}/{path.relative_to(folder).as_posix()}")
                    settled_copy(path, copy)
                except FileNotFoundError:        # removed since the folder was listed
                    continue
                info.type, info.linkname = tarfile.REGTYPE, ""
                info.size = copy.stat().st_size
                with copy.open("rb") as data:
                    tar.addfile(info, data)
                files += 1
        if not files:
            raise RuntimeError(f"{folder} is empty")
        check(partial, files)
        if group:
            shutil.chown(partial, group=group)
            os.chmod(partial, 0o640)
        os.replace(partial, target)
    finally:
        partial.unlink(missing_ok=True)
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Pack an app's settings folder into one archive.")
    ap.add_argument("folder", type=Path)
    ap.add_argument("target", type=Path, help="the .tar.gz to write; its folder must exist")
    ap.add_argument("--group", help="group that may read the archive (NetSentry's)")
    ap.add_argument("--skip", action="append", default=[], metavar="PATTERN",
                    help="file or folder name to leave out; may be repeated")
    a = ap.parse_args(argv)
    try:
        files = pack(a.folder, a.target, group=a.group, skip=tuple(a.skip))
    except (OSError, RuntimeError, sqlite3.Error, tarfile.TarError, LookupError) as e:
        print(f"app-backup: NOT made, the previous archive is untouched: {e}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "files": files, "bytes": a.target.stat().st_size}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

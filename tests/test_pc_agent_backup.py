"""The ``backup …`` words of tools/pc-agent/pc-agent.ps1, run the way OpenSSH runs the
script: by the real Windows PowerShell with ``-File``, the request in an environment
variable and the copy as lines of Base64 on standard input. Only its folder, its clock and the
account that may open the folder are the test's.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest

from netsentry.core.pc_agent import PcAgent, parse_backups
from test_pc_agent_anydesk import AGENT, POWERSHELL, windows

HEAD = b"age-encryption.org/v1\n"
OLD_SETTINGS = "$Core = 'C:\\none.psm1'\n$Services = @('lmstudio')\n$NeedsLogin = @()\n"


@lru_cache
def _me() -> str:
    out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True)
    return out.stdout.strip().split(",")[-1].strip('"')


def copy_of(n: int = 5000) -> bytes:
    """Looks like an age file. Bytes that a text stream would change are in it."""
    return HEAD + b"\r\n\x1a\x00\xff\xfe\xef\xbb\xbf" + os.urandom(n)


def lines_of(data: bytes) -> bytes:
    return b"".join(base64.b64encode(data[i:i + 24576]) + b"\n" for i in range(0, len(data), 24576))


class BackupPc:
    """An installed agent in a folder."""

    def __init__(self, root: Path, *, settings: str = "") -> None:
        self.root, self.folder = root, root / "backups"
        self.clock, self.script = root / "now.txt", root / "pc-agent.ps1"
        self.at("2026-12-07T09:00:00")
        text = AGENT.read_text("ascii")
        block = re.compile(r"^\$Core = .*?(?=^# ={70,}$)", re.S | re.M)
        mine = settings or (OLD_SETTINGS + f"$BackupFolder = '{self.folder}'\n"
                            "$BackupMaxMB = 40\n$BackupKeepFreeGB = 0.001\n")
        text, n = block.subn(lambda _: mine + "\n", text)
        assert n == 1
        self.text = text
        self.write(("$BkRights = @('S-1-5-18', 'S-1-5-32-544')",
                    f"$BkRights = @('S-1-5-18', 'S-1-5-32-544', '{_me()}')"),
                   ("function Get-BkNow { return [DateTime]::UtcNow }",
                    f"function Get-BkNow {{ return [DateTime]::Parse([IO.File]::ReadAllText("
                    f"'{self.clock}'), $AdInv, $AdUtc) }}"))

    def write(self, *changes: tuple[str, str]) -> None:
        for old, new in changes:
            assert self.text.count(old) == 1, old
            self.text = self.text.replace(old, new)
        self.script.write_text(self.text, "ascii")

    def at(self, when: str) -> None:
        self.clock.write_text(f"{when}Z", "ascii")

    def argv(self) -> str:
        # As in authorized_keys, through the shell OpenSSH starts by default.
        return ("cmd.exe /c powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
                f"-File {self.script}")

    @staticmethod
    def env(action: str) -> dict[str, str]:
        env = {**os.environ, "SSH_ORIGINAL_COMMAND": action}
        env.pop("PSModulePath", None)           # a PowerShell 7 parent's, which 5.1 cannot use
        return env

    def ask(self, action: str, data: bytes = b"") -> tuple[int, dict[str, Any]]:
        proc = subprocess.run(self.argv(), input=data, capture_output=True, timeout=120,
                              env=self.env(action))
        out = proc.stdout.decode()
        return proc.returncode, json.loads(out) if out.strip() else {}

    def put(self, data: bytes, size: int | None = None, sha: str = "") -> str:
        """Empty when it was kept, else the agent's reason."""
        size = len(data) if size is None else size
        sha = sha or hashlib.sha256(data).hexdigest()
        code, answer = self.ask(f"backup put {size} {sha}", lines_of(data))
        assert code == 0
        if answer["ok"]:
            assert answer == {"ok": True, "reason": None, "size": size, "sha256": sha}
            return ""
        return answer["reason"]

    def files(self) -> list[str]:
        return sorted(p.name for p in self.folder.iterdir()) if self.folder.exists() else []

    def runner(self, argv: list[str], *, stdin: Any, **kw: Any) -> Any:
        """For ``PcAgent(runner=…)``: this PC instead of ssh."""
        return subprocess.run(self.argv(), stdin=stdin, env=self.env(argv[-1]), **kw)

    def agent(self) -> PcAgent:
        return PcAgent("pc.example", "user", "/key", runner=self.runner)


@pytest.fixture
def pc(tmp_path: Path) -> BackupPc:
    return BackupPc(tmp_path)


@windows
def test_a_copy_arrives_byte_for_byte_and_is_listed(pc: BackupPc) -> None:
    assert pc.ask("backup list") == (0, {"ok": True, "count": 0, "newest": None})
    assert pc.files() == []
    data = copy_of(9_000_000)
    assert pc.put(data) == ""
    assert pc.files() == ["netsentry-2026-12-07T090000Z.age"]
    assert (pc.folder / pc.files()[0]).read_bytes() == data
    code, answer = pc.ask("backup list")
    assert (code, answer) == (0, {"ok": True, "count": 1, "newest": {
        "time": "2026-12-07T09:00:00Z", "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest()}})
    found = parse_backups(answer)
    assert found is not None and (found.count, found.size) == (1, len(data))
    (pc.folder / pc.files()[0]).write_bytes(data[:-1] + b"xy")      # the hash is the disk's
    assert pc.ask("backup list")[1]["newest"]["sha256"] != answer["newest"]["sha256"]


@windows
def test_more_bytes_than_said_are_not_read(pc: BackupPc) -> None:
    data = copy_of()
    code, answer = pc.ask(f"backup put {len(data)} {hashlib.sha256(data).hexdigest()}",
                          lines_of(data) + lines_of(b"more"))
    assert code == 0 and answer["ok"] and (pc.folder / pc.files()[0]).read_bytes() == data


@windows
def test_a_copy_that_arrives_slowly_is_whole(pc: BackupPc) -> None:
    """As over a network: the agent waits for bytes that are not there yet."""
    data = copy_of(400_000)
    p = subprocess.Popen(pc.argv(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         env=pc.env(f"backup put {len(data)} {hashlib.sha256(data).hexdigest()}"))
    assert p.stdin is not None and p.stdout is not None
    text = lines_of(data)
    for i in range(0, len(text), 50_000):               # not at the end of a line
        time.sleep(0.4)
        p.stdin.write(text[i:i + 50_000])
        p.stdin.flush()
    p.stdin.close()
    assert json.loads(p.stdout.read())["ok"] is True
    p.wait(30)
    p.stdout.close()
    assert (pc.folder / pc.files()[0]).read_bytes() == data


@windows
def test_what_is_refused_leaves_nothing_behind(pc: BackupPc) -> None:
    data = copy_of()
    assert pc.put(data, size=len(data) + 1) == "cut_off"
    assert pc.put(data, sha="0" * 64) == "hash"
    code, answer = pc.ask(f"backup put {len(data)} {hashlib.sha256(data).hexdigest()}", data)
    assert (code, answer) == (0, {"ok": False, "reason": "hash"})           # raw bytes
    assert pc.put(b"x" + data) == "not_age"
    assert pc.put(b"age") == "not_age"
    assert pc.put(data, size=40 * 1024 * 1024 + 1) == "too_large"
    pc.write(("$BackupKeepFreeGB = 0.001", "$BackupKeepFreeGB = 9000000"))
    assert pc.put(data) == "disk_full"
    assert pc.files() == []
    log = (pc.root / "agent.log").read_text("utf-8-sig")
    assert "refused: hash" in log and "0" * 64 not in log


@windows
def test_a_disk_that_fills_up_meanwhile(pc: BackupPc) -> None:
    pc.write(("    $to.Flush($true)\n", "    throw (New-Object IO.IOException 'full', 0x80070070)\n"))
    assert pc.put(copy_of()) == "disk_full" and pc.files() == []


@windows
def test_one_a_day_by_the_pcs_own_clock(pc: BackupPc) -> None:
    assert pc.put(copy_of()) == ""
    pc.at("2026-12-07T23:59:59")
    assert pc.put(copy_of()) == "today"
    pc.at("2026-12-08T00:00:01")
    assert pc.put(copy_of()) == ""
    pc.at("2026-12-01T00:00:00")
    assert pc.put(copy_of()) == "clock"
    assert len(pc.files()) == 2


@windows
def test_a_connection_that_breaks_or_hangs(pc: BackupPc) -> None:
    data = copy_of(3_000_000)
    action = f"backup put {len(data)} {hashlib.sha256(data).hexdigest()}"

    def wait_for(files: list[str]) -> None:
        end = time.monotonic() + 60
        while pc.files() != files:
            assert time.monotonic() < end, pc.files()
            time.sleep(0.1)

    def begin() -> "subprocess.Popen[bytes]":
        # Without cmd.exe in between, so that the agent itself can be ended.
        p = subprocess.Popen(pc.argv().removeprefix("cmd.exe /c "), stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env=pc.env(action))
        assert p.stdin is not None
        p.stdin.write(lines_of(data)[:2_000_000])
        p.stdin.flush()
        wait_for(["incoming.tmp"])
        return p

    p = begin()
    assert pc.put(data) == "busy"                   # never two at once
    p.kill()                                        # what sshd does when the connection is gone
    p.communicate()
    wait_for([])
    pc.write(("$BkIdleSeconds = 60 ", "$BkIdleSeconds = 2 "))
    p = begin()
    assert p.stdout is not None and json.loads(p.stdout.readline())["reason"] == "too_slow"
    p.wait(30)
    p.communicate()
    assert pc.files() == []
    (pc.folder / "incoming.tmp").write_bytes(b"left by a power cut")
    assert pc.put(data) == "" and pc.files() == ["netsentry-2026-12-07T090000Z.age"]


@windows
def test_only_the_exact_words(pc: BackupPc) -> None:
    sha = "a" * 64
    for word in ("backup", "backup put", "backup get 1", "backup read", "backup delete",
                 "backup rename", "backup list x", "Backup list", "backup  list",
                 f"backup put 0 {sha}", f"backup put -1 {sha}", f"backup put 1 {sha.upper()}",
                 f"backup put 1 {sha}a", f"backup put 1 {sha} x.age", f"backup put 1;x {sha}",
                 f"backup put 1234567890123 {sha}", f"backup put 01 {sha}"):
        assert pc.ask(word) == (64, {}), word
    assert pc.files() == []


def _rights(path: Path) -> str:
    return subprocess.run(["icacls", str(path)], capture_output=True, text=True).stdout


@windows
def test_the_folder_is_closed_again_when_rights_were_added(pc: BackupPc) -> None:
    assert pc.put(copy_of()) == ""
    before = _rights(pc.folder)
    subprocess.run(["icacls", str(pc.folder), "/grant", "*S-1-5-32-545:(OI)(CI)F"],
                   capture_output=True)
    assert _rights(pc.folder) != before
    pc.at("2026-12-08T09:00:00")
    assert pc.put(copy_of()) == "" and _rights(pc.folder) == before


@windows
def test_a_link_in_place_of_the_folder_is_refused(pc: BackupPc, tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(pc.folder), str(tmp_path / "elsewhere")],
                   capture_output=True)
    assert pc.put(copy_of()) == "folder" and list((tmp_path / "elsewhere").iterdir()) == []


@windows
def test_the_other_words_and_an_old_settings_block_still_work(tmp_path: Path) -> None:
    pc = BackupPc(tmp_path, settings=OLD_SETTINGS)
    code, answer = pc.ask("start lmstudio", b"bytes nobody asked for" * 10000)
    assert code == 0 and answer["reason"] == "not available on this PC"
    assert pc.ask("whoami", b"x") == (64, {})
    driver = tmp_path / "driver.ps1"
    driver.write_text(f"$NetSentryLoadOnly = $true; . '{pc.script}'\n"
                      "\"$BackupFolder|$BackupMaxMB|$BackupKeepFreeGB\"", "ascii")
    assert _run(driver).strip() == r"C:\ProgramData\NetSentry\backups|512|10"


def _run(driver: Path) -> str:
    out = subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                          "Bypass", "-File", str(driver)], capture_output=True, text=True,
                         env=BackupPc.env(""), timeout=300)
    assert out.returncode == 0, out.stderr
    return out.stdout


# ─── tidying ────────────────────────────────────────────────────

def _tidy(pc: BackupPc, days: list[datetime]) -> list[list[datetime]]:
    """Plays one accepted copy at each time; returns what is kept after each."""
    driver = pc.root / "tidy.ps1"
    times = ",".join(f"'{d:%Y-%m-%dT%H:%M:%SZ}'" for d in days)
    driver.write_text(
        f"$NetSentryLoadOnly = $true; . '{pc.script}'; $have = @()\n"
        f"foreach ($t in {times}) {{ $now = [DateTime]::Parse($t, $AdInv, $AdUtc)\n"
        "  $have += [pscustomobject]@{ Name = $t; Time = $now }\n"
        "  $gone = @(Get-BkSurplus $have $now | ForEach-Object Name)\n"
        "  $have = @($have | Where-Object { $gone -notcontains $_.Name })\n"
        "  ($have | ForEach-Object Name) -join ' ' }\n", "ascii")
    return [[datetime.fromisoformat(x) for x in line.split()] for line in _run(driver).splitlines()]


START = datetime(2026, 1, 4, 9, tzinfo=timezone.utc)


@windows
def test_tidying_over_two_years_of_weekly_copies(pc: BackupPc) -> None:
    weeks = [START + timedelta(days=7 * i) for i in range(104)]
    states = _tidy(pc, weeks)
    assert len(states) == len(weeks)
    for n, kept in enumerate(states, 1):
        so_far, now = weeks[:n], weeks[n - 1]
        assert kept[-8:] == so_far[-8:]
        assert all(d in kept for d in so_far if now - d <= timedelta(days=30))
        months = sorted({(d.year, d.month) for d in so_far})[-13:]
        assert all(min(d for d in so_far if (d.year, d.month) == m) in kept for m in months)
        assert len(kept) <= 8 + 13


@windows
def test_a_hostile_host_cannot_push_the_good_copies_out(pc: BackupPc) -> None:
    good = [START + timedelta(days=7 * i) for i in range(26)]              # January to June
    bad = [good[-1] + timedelta(days=i) for i in range(1, 180)]            # one every day
    kept = _tidy(pc, good + bad)
    assert len([d for d in kept[-1] if d in good]) == 6                    # one of every month
    assert all(d in kept[len(good) + 20] for d in good[-2:])
    # A clock that jumps ten years makes everything "old", and one a month still stays.
    jumped = _tidy(pc, [*good, START + timedelta(days=3650)])[-1]
    assert len([d for d in jumped if d in good]) >= 7


@windows
def test_old_files_are_really_deleted_and_strangers_are_not(pc: BackupPc) -> None:
    pc.folder.mkdir()
    for i in range(20):
        day = START + timedelta(days=i)
        (pc.folder / f"netsentry-{day:%Y-%m-%dT%H%M%S}Z.age").write_bytes(b"x")
    (pc.folder / "notes.txt").write_text("mine")
    assert pc.put(copy_of()) == ""                                         # in December
    left = pc.files()
    assert "notes.txt" in left and "netsentry-2026-01-04T090000Z.age" in left
    assert len(left) == 1 + 8 + 1                       # notes, the newest 8, January's first

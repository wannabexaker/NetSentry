"""tools/anydesk-reporter, run by the real Windows PowerShell against the real read
service on loopback.

Everything is copied into the test's folder and pointed there: the "profile" whose
AnyDesk folder is read, the folder it installs to, the log. Processes, services,
connections and every scheduled-task cmdlet are replaced before anything is called, so
these tests never see an AnyDesk, a task or a Tailscale of the machine they run on.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from netsentry.core import app_link
from netsentry.core.pc_agent import parse_anydesk
from read_service_kit import IDS, LAPTOP, Clock, FakeTailscaled, Running, sha
from test_pc_agent_anydesk import (
    AGENT,
    CONF,
    PHONE,
    POWERSHELL,
    UP,
    request,
    started,
    stopped,
    windows,
)

TOOL = AGENT.parents[1] / "anydesk-reporter"
SCRIPTS = ("reporter.ps1", "install.ps1", "uninstall.ps1")
WINDOW = AGENT.parents[1] / "common" / "window.ps1"
EXE = r"D:\Invented\AnyDesk.exe"
PAIRING, SALT, CODE = "00112233445566778899aabbccddeeff", bytes(range(16)), "ACDE3467"
MINE = "0a1b2c3d"
CREDENTIAL = "R" + "eporter-_example" * 2 + "x" * 10        # 43 characters, invented

# Stand-ins for everything outside the test's folder. $World is what they act on.
WORLD = r"""
$World = @{ Procs = @(); Calls = @(); Task = $null; RegisterFails = $false; Starts = $true; Hold = $null; Slept = 0 }
function Note([string]$what) { $World.Calls += $what }
function Get-RpAddress([string]$text) { if ($text -ceq '127.0.0.1') { [Net.IPAddress]::Loopback } }
function Get-RpSource($to, $port) { if (-not $World.TailscaleOff) { [Net.IPAddress]::Parse('127.0.0.2') } }
function Get-CimInstance { param($ClassName, $Filter, $ErrorAction)
    if ($ClassName -eq 'Win32_Process') { return $World.Procs }
    if ($ClassName -ne 'Win32_Service') { throw "unexpected $ClassName" } }
function Get-NetTCPConnection { param($State, $ErrorAction) }
function Get-Service { throw 'not used' }
function Get-ScheduledTask { param($TaskName, $TaskPath, $ErrorAction)
    if ($TaskName -cne 'NetSentry AnyDesk reporter' -or -not $World.Task) { throw 'not found' }; $World.Task }
function Unregister-ScheduledTask { param($TaskName, $TaskPath, $Confirm, $ErrorAction) Note 'unregister'; $World.Task = $null }
function Stop-ScheduledTask { param($TaskName, $TaskPath, $ErrorAction) Note 'stop-task' }
function Start-ScheduledTask { param($TaskName, $TaskPath, $ErrorAction) Note 'start'
    if ($World.Starts) { $World.Hold = Open-RpLock } }
function New-ScheduledTaskAction { param($Execute, $Argument) [pscustomobject]@{ Execute = $Execute; Arguments = $Argument } }
function New-ScheduledTaskTrigger { param([switch]$AtLogOn, $User, [switch]$Once, $At, $RepetitionInterval)
    [pscustomobject]@{ AtLogOn = [bool]$AtLogOn; User = $User; Repetition = $(if ($RepetitionInterval) { "$RepetitionInterval" }) } }
function New-ScheduledTaskSettingsSet { param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$StartWhenAvailable, [switch]$Hidden, $MultipleInstances, $ExecutionTimeLimit)
    [pscustomobject]@{ Battery = ($AllowStartIfOnBatteries -and $DontStopIfGoingOnBatteries); Hidden = [bool]$Hidden; Instances = $MultipleInstances; Limit = "$ExecutionTimeLimit" } }
function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) [pscustomobject]@{ User = $UserId; Logon = $LogonType; Level = $RunLevel } }
function Register-ScheduledTask { param($TaskName, $TaskPath, $Action, $Trigger, $Settings, $Principal, $Description, [switch]$Force, $ErrorAction)
    if ($World.RegisterFails) { throw 'Access is denied.' }
    Note 'register'
    $World.Task = [pscustomobject]@{ Actions = @($Action); Trigger = $Trigger; Settings = $Settings; Principal = $Principal } }
"""

# The reporter itself, loaded from the folder it was "installed" to.
REPORTER = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ReporterLoadOnly = 'all'
. '@APP@\reporter.ps1'
""" + WORLD + r"""
$RpProfile = '@HOME@'
$AdData = '@HOME@\no-such-folder'
$RpHttpSeconds = 5
$Clock = @{ Now = [DateTime]::Parse('2026-12-07T13:00:00Z', $AdInv, $AdUtc); Looks = 0 }
function Get-RpNow { return $Clock.Now }
function Get-RpAnyDeskIds { $World.Procs | ForEach-Object { $_.ProcessId } }
$RealStatus = ${function:Get-AdStatus}
function Get-AdStatus { $Clock.Looks++; return (& $RealStatus) }
function Get-AuthenticodeSignature { param($LiteralPath, $ErrorAction) throw 'no file' }
function Proc([int]$id, $rest, [string]$when = '2026-12-07T08:00:00Z') {
    $line = $(if ($null -ne $rest) { '"@EXE@" ' + $rest })
    [pscustomobject]@{ ProcessId = $id; CommandLine = $line; ExecutablePath = $(if ($null -ne $rest) { '@EXE@' })
        CreationDate = [DateTime]::Parse($when, $AdInv, $AdUtc).ToLocalTime() } }
$Open = @((Proc 10 ''), (Proc 11 '--local-service'), (Proc 12 '--local-control'))
function Go([int]$seconds = 10) { $Clock.Now = $Clock.Now.AddSeconds($seconds); Step-Reporter $s }
"""

INSTALLER = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$InstallerLoadOnly = $true
. '@SOURCE@\anydesk-reporter\install.ps1'
""" + WORLD + r"""
$RpFolder = '@LOCAL@\NetSentry\anydesk-reporter'
$RpStopSeconds = 2
function Start-Sleep { param($Seconds, $Milliseconds) $World.Slept++ }
function Out-Json($value) { $value | ConvertTo-Json -Depth 6 -Compress }
"""


def _ps(script: str, folder: Path) -> list[str]:
    driver = folder / "driver.ps1"
    driver.write_text(script, encoding="utf-8-sig")
    return [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(driver)]


def _env() -> dict[str, str]:
    env = {**os.environ, "SSH_ORIGINAL_COMMAND": ""}
    env.pop("PSModulePath", None)               # a PowerShell 7 parent's, which 5.1 cannot use
    return env


class Laptop:
    """A pretend laptop in a folder, and NetSentry's read service."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.app, self.home, self.local = root / "app", root / "home", root / "local"
        self.source, self.shared = root / "source", root / "shared"
        self.anydesk = self.home / "AppData" / "Roaming" / "AnyDesk"
        for folder in (self.app, self.anydesk, self.local, self.source / "pc-agent",
                       self.source / "anydesk-reporter", self.source / "common", self.shared / "export",
                       self.shared / "inbox"):
            folder.mkdir(parents=True)
        for name in SCRIPTS:
            shutil.copy(TOOL / name, self.source / "anydesk-reporter")
        shutil.copy(WINDOW, self.source / "common")
        shutil.copy(AGENT, self.source / "pc-agent")
        shutil.copy(AGENT, self.app)
        shutil.copy(TOOL / "reporter.ps1", self.app)
        self.put("apps.json", {"Schema": "netsentry.apps/1", "Revision": "ab" * 16, "Apps": []})
        self.put("pairing.json", {"Schema": "netsentry.pairing/1", "Open": None, "Done": []})
        self.listed()
        self.clock = Clock(1_796_000_000.0)
        self.service = Running(self.shared, self.clock, FakeTailscaled())

    def put(self, name: str, data: Any) -> None:
        tmp = self.shared / f"{name}.tmp"
        tmp.write_bytes(json.dumps(data).encode())
        os.replace(tmp, self.shared / "export" / name)

    def listed(self, *ids: str, token: str = CREDENTIAL, **changes: Any) -> None:
        self.put("reporters.json", {
            "Schema": "netsentry.reporters/1", "Revision": "cd" * 16, "Reporters": [
                {"Id": i, "StableID": IDS[LAPTOP], "TokenHash": sha(token), "Paused": False,
                 **changes} for i in ids]})

    def open_code(self, role: str = "reporter") -> None:
        self.put("pairing.json", {"Schema": "netsentry.pairing/1", "Done": [], "Open": {
            "Id": PAIRING, "Salt": SALT.hex(), "CodeHash": app_link.code_hash(CODE, SALT),
            "Expires": self.clock.now + 600, "Role": role}})

    def trace(self, *lines: str) -> None:
        (self.anydesk / "ad.trace").write_bytes(("\r\n".join(lines) + "\r\n").encode())

    def fill(self, text: str) -> str:
        for name, value in (("APP", self.app), ("HOME", self.home), ("LOCAL", self.local),
                            ("SOURCE", self.source), ("EXE", EXE)):
            text = text.replace(f"@{name}@", str(value))
        return text

    def run(self, script: str, head: str = REPORTER) -> str:
        proc = subprocess.run(_ps(self.fill(head + script), self.root), capture_output=True,
                              text=True, encoding="utf-8", timeout=180, env=_env(),
                              stdin=subprocess.DEVNULL)
        assert proc.returncode == 0, proc.stderr + proc.stdout
        return proc.stdout.strip()

    def report(self, script: str) -> Any:
        """Runs with a saved connection and a fresh state in ``$s``."""
        return json.loads(self.run(
            f"Save-RpConnection '127.0.0.1' {self.service.port} '{CREDENTIAL}'\n"
            f"$s = New-RpState (Read-RpConnection)\n{script}"))

    def install(self, script: str) -> Any:
        return json.loads(self.run(script, INSTALLER))

    def inbox(self, name: str = MINE) -> dict[str, Any] | None:
        path = self.shared / "inbox" / f"anydesk-{name}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def log(self, folder: Path | None = None) -> str:
        path = (folder or self.app) / "reporter.log"
        return path.read_text(encoding="utf-8-sig") if path.exists() else ""


@pytest.fixture()
def laptop(tmp_path: Path):
    it = Laptop(tmp_path)
    yield it
    it.service.stop()


# ─── the scripts as text (everywhere) ───────────────────────────

def test_the_scripts_are_ascii_with_lf_and_never_touch_anydesk() -> None:
    for name in (*SCRIPTS, WINDOW):
        raw = (TOOL / name).read_bytes()
        assert raw.isascii() and b"\r" not in raw, name
        code = "\n".join(ln.split(" # ")[0] for ln in raw.decode().splitlines()
                         if not ln.lstrip().startswith("#"))
        for forbidden in ("Invoke-Expression", "iex ", "Start-Process", "Stop-Process",
                          "Stop-Service", "Start-Service", "Invoke-WebRequest", "WebClient",
                          "HttpListener", "TcpListener", "Invoke-AdO", "AnyDesk.exe", "-RunLevel H"):
            assert forbidden not in code, (name, forbidden)


# ─── what it sends ──────────────────────────────────────────────

@windows
def test_a_portable_anydesk_from_closed_to_a_session_and_back(laptop: Laptop) -> None:
    laptop.listed(MINE)
    laptop.trace(UP)
    (laptop.anydesk / "system.conf").write_text(CONF)
    trace = laptop.anydesk / "ad.trace"
    start = "`r`n".join((request("12:59:00.000", 50, f"Phone ({PHONE})"),
                         started("12:59:02.000", 50))).replace("'", "''")
    shot = (f"Copy-Item '{laptop.shared}\\inbox\\anydesk-{MINE}.json' "
            f"'{laptop.root}\\shot@N@.json'\n")
    script = "Go\n" + shot.replace("@N@", "0") + \
        "$World.Procs = $Open; Go\n" + shot.replace("@N@", "1") + \
        f"[IO.File]::AppendAllText('{trace}', \"{start}`r`n\")\n" \
        "$World.Procs = $Open + (Proc 50 '--backend' '2026-12-07T12:58:59Z'); Go\n" + \
        shot.replace("@N@", "2") + \
        "$World.Procs = $Open + (Proc 50 $null '2026-12-07T12:58:59Z'); Go 60; Go 300\n" + \
        shot.replace("@N@", "3") + "Out-Json $Clock.Looks"
    assert laptop.report(script) == 5
    shots = [json.loads((laptop.root / f"shot{n}.json").read_text())["Report"] for n in range(4)]
    closed, opened, used, elevated = (parse_anydesk(x) for x in shots)
    assert (closed.install, closed.running, closed.processes, closed.active) == (
        "portable", False, 0, ())
    assert closed.settings is not None and closed.settings.acl is True
    assert opened.running is True and opened.active == () and opened.unexplained == ""
    assert [(x.dir, x.peer, x.alias) for x in used.active or ()] == [("in", PHONE, "Phone")]
    # Its command line cannot be read without rights: the log still explains the session.
    assert [x.peer for x in elevated.active or ()] == [PHONE]
    assert "ab" * 16 not in json.dumps(shots)                  # no password hash


@windows
def test_an_unreadable_process_without_a_log_line_is_not_nobody(laptop: Laptop) -> None:
    laptop.listed(MINE)
    laptop.trace(UP)
    laptop.report("$World.Procs = $Open + (Proc 60 $null); Go; '0'")
    report = (laptop.inbox() or {})["Report"]
    assert report["active"] is None and report["unexplained"] == "other"


@windows
def test_only_this_accounts_folder_is_read(laptop: Laptop) -> None:
    laptop.listed(MINE)
    other = laptop.home.parent / "other" / "AppData" / "Roaming" / "AnyDesk"
    other.mkdir(parents=True)
    (other / "ad.trace").write_bytes(f"{UP}\r\n".encode())
    laptop.report("Go; '0'")
    report = (laptop.inbox() or {})["Report"]
    assert (report["install"], report["trace"], report["recent"]) == ("none", "missing", [])


@windows
def test_it_costs_next_to_nothing_while_anydesk_is_closed(laptop: Laptop) -> None:
    laptop.listed(MINE)
    laptop.trace(UP)
    looks = laptop.report(
        "$n = @(); Go; for ($i = 0; $i -lt 28; $i++) { Go }; $n += $Clock.Looks\n"     # 280 s
        "Go; $n += $Clock.Looks\n"                                                     # 5 minutes
        f"[IO.File]::AppendAllText('{laptop.anydesk}\\ad.trace', \"x`r`n\"); Go; $n += $Clock.Looks\n"
        "Go; $n += $Clock.Looks\n"
        "$World.Procs = $Open; Go; $n += $Clock.Looks; 1..5 | ForEach-Object { Go }; $n += $Clock.Looks\n"
        "Go; $n += $Clock.Looks; Out-Json $n")
    assert looks == [1, 2, 3, 3, 4, 4, 5]
    hours = laptop.service.usage()["Apps"][MINE]["Hours"]
    assert sum(hours.values()) == 3             # first, after 5 minutes, AnyDesk opened


# ─── when it does not get through ───────────────────────────────

@windows
def test_it_waits_longer_and_longer_and_comes_back(laptop: Laptop) -> None:
    laptop.listed(MINE)
    waits = laptop.report(
        "$World.TailscaleOff = $true; $w = @()\n"
        "for ($i = 0; $i -lt 7; $i++) { $s.TryAt = [DateTime]::MinValue; Go; $w += $s.Wait }\n"
        "$before = $Clock.Looks; Go 50; $w += ($Clock.Looks - $before)\n"     # waiting: no look
        "$World.TailscaleOff = $false\n"
        "Go 60; Go 80; Go 80; Go 80; $w += $s.Wait; $w += $s.Said; Out-Json $w")
    assert waits == [15, 30, 60, 120, 240, 300, 300, 0, 0, "reports arrive"]
    assert laptop.inbox() is not None
    assert laptop.log().count("no connection (tailscale-off)") == 1           # once, not seven times


@windows
def test_after_sleep_it_reports_at_once(laptop: Laptop) -> None:
    laptop.listed(MINE)
    got = laptop.report(
        "Go; $r = @(); $World.TailscaleOff = $true\n"
        "for ($i = 0; $i -lt 6; $i++) { $s.TryAt = [DateTime]::MinValue; $s.SentAt = $s.TryAt; Go }\n"
        "$r += $s.Wait; $World.TailscaleOff = $false\n"
        "Go 95; $r += $s.Wait; $r += $s.Said\n"
        "$s.Said = ''; Go -3600; $r += $s.Said; Out-Json $r")                 # the clock was set back
    assert got == [300, 0, "reports arrive", "reports arrive"]


@windows
def test_unknown_paused_and_too_many(laptop: Laptop) -> None:
    got = laptop.report(                                    # nobody is on the list
        "Go; $r = @($s.Wait, $s.Said); Go 600; $r += $Clock.Looks; Go 3600; $r += $Clock.Looks; Out-Json $r")
    assert got[0] == 3600 and "does not know this PC" in got[1] and "install.ps1" in got[1]
    assert got[2:] == [1, 2]                                # and then once an hour
    laptop.listed(MINE, Paused=True)
    got = laptop.report("Go; Out-Json @($s.Wait, $s.Said)")
    assert got[0] == 15 and "(403 paused)" in got[1] and laptop.inbox() is None
    laptop.listed(MINE)
    got = laptop.report("for ($i = 0; $i -lt 13; $i++) { $s.SentAt = [DateTime]::MinValue; Go }\n"
                        "Out-Json @($s.Wait, $s.Said)")
    assert got[0] == 60 and "(429 rate-limited)" in got[1]


@windows
def test_a_look_that_fails_is_logged_by_its_type_only(laptop: Laptop) -> None:
    laptop.listed(MINE)
    laptop.run(f"Save-RpConnection '127.0.0.1' {laptop.service.port} '{CREDENTIAL}'\n"
               f"function Get-AdStatus {{ throw (New-Object IO.IOException 'id {PHONE}') }}\n"
               f"function Start-Sleep {{ param($Seconds) [IO.File]::WriteAllText('{laptop.app}\\stop', '') }}\n"
               "Start-Reporter")
    log = laptop.log()
    assert "AnyDesk could not be looked at (IOException)" in log and PHONE not in log
    assert "started" in log and "stopped" in log


def _until(what: Callable[[], Any], seconds: float = 60.0) -> Any:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        found = what()
        if found:
            return found
        time.sleep(0.2)
    raise AssertionError("did not happen in time")


@windows
def test_the_running_program_end_to_end(laptop: Laptop) -> None:
    """The real loop in a process of its own: a session, a removal, one at a time, stop."""
    laptop.listed(MINE)
    laptop.trace(UP)
    run = laptop.fill(REPORTER + (
        f"if (-not (Test-Path '{laptop.app}\\connection.dat')) {{ "
        f"Save-RpConnection '127.0.0.1' {laptop.service.port} '{CREDENTIAL}' }}\n"
        "$RpLookEvery = 1; $World.Procs = $Open + (Proc 50 '--backend')\n"
        "function Get-RpNow { [DateTime]::UtcNow }\nStart-Reporter"))
    argv = _ps(run, laptop.root)
    first = subprocess.Popen(argv, env=_env(), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        _until(lambda: (laptop.inbox() or {}).get("Report", {}).get("unexplained") == "backend")
        assert subprocess.run(argv, env=_env(), stdin=subprocess.DEVNULL, timeout=60).returncode == 0
        assert laptop.log().count("started") == 1               # the second one ended at once
        laptop.trace(UP, request("12:00:00.100", 50, f"Phone ({PHONE})"), started("12:00:02.000", 50))
        _until(lambda: (laptop.inbox() or {})["Report"]["active"])
        laptop.listed()                                         # removed in Telegram
        laptop.service.api.flush()
        assert laptop.inbox() is None
        laptop.trace(UP, request("12:00:00.100", 50, f"Phone ({PHONE})"),
                     started("12:00:02.000", 50), stopped("12:10:00.000", 50))
        _until(lambda: "does not know this PC" in laptop.log())
        laptop.service.api.flush()
        assert laptop.inbox() is None and first.poll() is None
    finally:
        (laptop.app / "stop").write_bytes(b"")
        out, _ = first.communicate(timeout=60)
    assert first.returncode == 0 and not out.strip()
    log = laptop.log()
    assert log.rstrip().endswith("stopped")
    for private in (PHONE, "Phone", CREDENTIAL, sha(CREDENTIAL), "127.0.0.1", MINE):
        assert private not in log
    assert CREDENTIAL.encode() not in (laptop.app / "connection.dat").read_bytes()


# ─── where it sends to ──────────────────────────────────────────

# The real Get-RpAddress and Get-RpSource, without the stand-ins.
REAL = r"""
$ErrorActionPreference = 'Stop'
$ReporterLoadOnly = 'common'
. '@APP@\reporter.ps1'
"""


@windows
def test_only_tailscale_addresses(laptop: Laptop) -> None:
    good = ["100.64.0.0", "100.100.1.2", "100.127.255.255"]
    bad = ["100.63.0.1", "100.128.0.1", "127.0.0.1", "192.0.2.1", "100.64.0.256", "100.64.1",
           "netsentry-host", "100.64.0.1.example.com", "100.64.0.1 ", "::1", "", "1681915905"]
    out = laptop.run("@(" + ", ".join(f"'{a}'" for a in good + bad) + ") | ForEach-Object "
                     "{ [bool](Get-RpAddress $_) }", REAL)
    assert out.split() == ["True"] * len(good) + ["False"] * len(bad)
    out = laptop.run("try { Invoke-RpRequest '127.0.0.1' 1 'GET' '/' '' '' } catch { 'refused' }", REAL)
    assert out == "refused"


@windows
def test_the_way_must_lead_through_the_tailscale_adapter(laptop: Laptop) -> None:
    """Loopback is never Tailscale, so this says "off" on every machine, and sends nothing."""
    out = laptop.run("function Get-RpAddress($t) { [Net.IPAddress]::Loopback }\n"
                     f"(Invoke-RpRequest 'x' {laptop.service.port} 'GET' '/v1/cards' '' '').Error", REAL)
    assert out == "tailscale-off" and laptop.service.usage()["Refused"] == {}


@windows
def test_a_damaged_or_changed_connection_is_not_used(laptop: Laptop) -> None:
    laptop.run("Save-RpConnection '127.0.0.1' 80 'short'\nStart-Reporter")
    (laptop.app / "connection.dat").write_bytes(b"x" * 300)
    laptop.run("Start-Reporter")
    (laptop.app / "connection.dat").unlink()
    laptop.run("Start-Reporter")
    assert laptop.log().count("the connection could not be read") == 3


@windows
def test_the_log_stays_small(laptop: Laptop) -> None:
    laptop.run("1..1500 | ForEach-Object { Write-RpLog ('x' * 120) }")
    sizes = [p.stat().st_size for p in laptop.app.glob("reporter.log*")]
    assert len(sizes) == 2 and max(sizes) < 70_000


# ─── connecting and installing ──────────────────────────────────

@windows
def test_the_number_and_the_token(laptop: Laptop) -> None:
    out = laptop.install(
        "$t = New-RpToken; Out-Json @($t, (Get-RpTokenHash $t), (New-RpToken), "
        f"(Get-InNumber '{PAIRING}' '{sha(CREDENTIAL)}' '{IDS[LAPTOP]}'), (Get-InNumber 'a' 'bc' 'd'))")
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", out[0]) and out[1] == sha(out[0]) != out[2]
    assert out[3] == app_link.pairing_number(PAIRING, sha(CREDENTIAL), IDS[LAPTOP])
    assert out[4] == app_link.pairing_number("a", "bc", "d")


def _pair(laptop: Laptop, code: str = "acde-3467") -> str:
    return f"$p = Start-InPairing '127.0.0.1' '{laptop.service.port}' '{code}'\n"


@windows
def test_what_can_go_wrong_before_a_number_is_shown(laptop: Laptop) -> None:
    say = "Out-Json $p.Text"
    assert "No code is open" in laptop.install(_pair(laptop) + say)
    laptop.open_code()
    assert "8 letters and digits" in laptop.install(_pair(laptop, "ACDE") + say)
    assert "not right" in laptop.install(_pair(laptop, "AAAA-AAAA") + say)
    laptop.open_code("viewer")
    assert "another kind of program" in laptop.install(_pair(laptop) + say)
    assert "Tailscale is not connected" in laptop.install(
        "$World.TailscaleOff = $true\n" + _pair(laptop) + say)
    assert "No Tailscale machine" in laptop.install(
        "function Find-InMachine($t) { $null }\n" + _pair(laptop) + say)
    assert "does not answer" in laptop.install(
        "$p = Start-InPairing '127.0.0.1' '1' 'ACDE-3467'\n" + say)
    assert list(laptop.local.iterdir()) == []


@windows
def test_cancelled_or_refused_leaves_nothing_behind(laptop: Laptop) -> None:
    laptop.open_code()
    script = (
        "$ui = New-InWindow\n"
        f"$ui.Machine.Text = '127.0.0.1'; $ui.Port.Text = '{laptop.service.port}'; $ui.Code.Text = 'ACDE3467'\n"
        "Invoke-InConnect $ui; $r = @($ui.Number.Text, $ui.Where.Text, \"$($ui.PageCompare.Visibility)\"); Invoke-InPoll $ui; $r += $ui.Number.Text\n"
        "$done = @{ TokenHash = (Get-RpTokenHash $ui.Pairing.Token); StableID = '" + IDS[LAPTOP] + "'; Result = 'refused' }\n"
        "$file = @{ Schema = 'netsentry.pairing/1'; Open = $null; Done = @($done) } | ConvertTo-Json -Depth 4\n"
        f"[IO.File]::WriteAllText('{laptop.shared}\\export\\pairing.json', $file)\n"
        "Invoke-InPoll $ui; $r += $ui.Text.Text; $r += \"$($ui.PageEnter.Visibility)\"; Out-Json ($r + $World.Calls)")
    shown, where, page, again, refused, back = laptop.install(script)
    assert re.fullmatch(r"\d{3} \d{3}", shown) and again == shown
    assert "at 127.0.0.1" in where and page == "Visible"
    assert "refused" in refused and "Nothing was installed" in refused and back == "Visible"
    assert list(laptop.local.iterdir()) == []


INSTALLED = "$p = @{ Address = '127.0.0.1'; Port = 8790; Token = '" + CREDENTIAL + "' }\n"


@windows
def test_allowed_installs_for_this_account_only(laptop: Laptop) -> None:
    out = laptop.install(INSTALLED + (
        "$World.Problem = Install-InReporter $p\n"
        "$me = [Security.Principal.WindowsIdentity]::GetCurrent()\n"
        "$rights = @(Get-ChildItem $RpFolder -File | ForEach-Object { $f = $_.FullName\n"
        "  [IO.File]::GetAccessControl($f).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |\n"
        "    ForEach-Object { $_.IdentityReference.Value } } | Where-Object { $_ -ne $me.User.Value } | Sort-Object -Unique)\n"
        "Out-Json ([ordered]@{ problem = $World.Problem; calls = $World.Calls; task = $World.Task; me = $me.Name\n"
        "  tight = (Test-RpRights $RpFolder); others = $rights; connection = (Read-RpConnection).Token\n"
        "  files = @(Get-ChildItem $RpFolder -Force | ForEach-Object Name | Sort-Object) })"))
    assert out["problem"] == "" and out["calls"] == ["register", "start"]
    assert out["tight"] is True and out["others"] == ["S-1-5-18", "S-1-5-32-544"]
    assert out["connection"] == CREDENTIAL
    assert out["files"] == ["connection.dat", "pc-agent.ps1", "reporter.ps1", "running.lock",
                            "uninstall.ps1", "window.ps1"]
    folder = laptop.local / "NetSentry" / "anydesk-reporter"
    assert (folder / "pc-agent.ps1").read_bytes() == AGENT.read_bytes()
    assert (folder / "window.ps1").read_bytes() == WINDOW.read_bytes()
    task = out["task"]
    (action,) = task["Actions"] if isinstance(task["Actions"], list) else [task["Actions"]]
    assert action["Execute"].lower().endswith(r"\system32\conhost.exe")
    assert action["Arguments"].endswith(f'-File "{folder}\\reporter.ps1"')
    assert CREDENTIAL not in json.dumps(task)
    assert task["Trigger"] == {"AtLogOn": True, "User": out["me"], "Repetition": "00:05:00"}
    assert task["Settings"] == {"Battery": True, "Hidden": True, "Instances": "IgnoreNew",
                                "Limit": "00:00:00"}
    assert task["Principal"] == {"User": out["me"], "Logon": "Interactive", "Level": "Limited"}


@windows
@pytest.mark.parametrize("problem, words", [
    ("$World.RegisterFails = $true", "Access is denied"), ("$World.Starts = $false", "did not start"),
    ("function Test-RpRights { $false }", "rights of the folder")])
def test_a_first_installation_that_fails_is_taken_back(laptop: Laptop, problem: str, words: str) -> None:
    said = laptop.install(f"{INSTALLED}{problem}\nOut-Json @((Install-InReporter $p), [bool]$World.Task)")
    assert words in said[0] and said[1] is False
    assert list(laptop.local.iterdir()) == []


@windows
def test_again_updates_or_connects_again_and_tightens_the_rights(laptop: Laptop) -> None:
    other = "N" * 43
    out = laptop.install(INSTALLED + (
        "$r = @((Install-InReporter $p)); $World.Hold.Dispose()\n"
        "[IO.File]::WriteAllText(\"$RpFolder\\anydesk.key\", 'k'); [IO.File]::WriteAllText(\"$RpFolder\\reporter.ps1\", 'old')\n"
        "icacls $RpFolder /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null\n"
        "icacls \"$RpFolder\\connection.dat\" /grant '*S-1-1-0:R' | Out-Null\n"
        "$r += (Test-RpRights $RpFolder); $r += (Install-InReporter $null); $World.Hold.Dispose()\n"
        "$r += (Test-RpRights $RpFolder); $r += (Read-RpConnection).Token\n"
        "$r += (icacls \"$RpFolder\\connection.dat\" | Out-String) -match 'S-1-1-0|Everyone'\n"
        "$r += (Get-Item \"$RpFolder\\reporter.ps1\").Length -gt 1000\n"
        f"$p.Token = '{other}'; $r += (Install-InReporter $p); $r += (Read-RpConnection).Token\n"
        "$r += [IO.File]::ReadAllText(\"$RpFolder\\anydesk.key\"); Out-Json $r"))
    assert out == ["", False, "", True, CREDENTIAL, False, True, "", other, "k"]


@windows
def test_a_link_in_place_of_the_folder_is_refused(laptop: Laptop) -> None:
    target = laptop.root / "elsewhere"
    target.mkdir()
    (target / "reporter.ps1").write_text("keep")
    said = laptop.install(
        f"{INSTALLED}[void][IO.Directory]::CreateDirectory((Split-Path $RpFolder))\n"
        f"New-Item -ItemType Junction -Path $RpFolder -Value '{target}' | Out-Null\n"
        "Out-Json @((Install-InReporter $p), (Remove-RpAll).Count)")
    assert "link" in said[0] and said[1] == 1
    assert [p.name for p in target.iterdir()] == ["reporter.ps1"]


@windows
def test_uninstall_removes_task_token_and_files_and_nothing_else(laptop: Laptop) -> None:
    head = INSTALLER + (f"{INSTALLED}[void](Install-InReporter $p)\n"
                        "[IO.File]::WriteAllText(\"$RpFolder\\anydesk.key\", 'k')\n"
                        "$keep = $RpFolder; $World.Hold.Dispose(); $UninstallerLoadOnly = $true\n"
                        ". \"$keep\\uninstall.ps1\"\n") + WORLD.split("function Note")[1].join(
                            ["function Note", ""]) + "\n$RpFolder = $keep; $RpStopSeconds = 2\n"
    task = "$World.Task = [pscustomobject]@{ Actions = @() }\n"
    said = json.loads(laptop.run(f"{task}$a = Invoke-Uninstall; $b = Invoke-Uninstall\n"
                                 "Out-Json @($a, $b, [bool]$World.Task)", head))
    assert "was removed" in said[0] and "Remove it there too" in said[0] and said[2] is False
    assert "not installed" in said[1] and list(laptop.local.iterdir()) == []
    said = json.loads(laptop.run(f"{task}[IO.File]::WriteAllText(\"$RpFolder\\notes.txt\", 'mine')\n"
                                 "Out-Json @((Invoke-Uninstall), 0)", head))
    folder = laptop.local / "NetSentry" / "anydesk-reporter"
    assert "other files" in said[0] and [p.name for p in folder.iterdir()] == ["notes.txt"]


@windows
def test_the_name_is_looked_up_once_and_must_be_tailscales(laptop: Laptop) -> None:
    out = laptop.install(
        "function Get-RpAddress([string]$t) { if ($t -match '^100\\.(6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.') { [Net.IPAddress]::Parse($t) } }\n"
        "Out-Json @(' 100.64.0.9 ', 'localhost', '192.0.2.1', 'a b', 'x;y', '' | "
        "ForEach-Object { [string](Find-InMachine $_) })")
    assert out == ["100.64.0.9", "", "", "", "", ""]

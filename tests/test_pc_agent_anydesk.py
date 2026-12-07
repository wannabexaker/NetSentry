"""The ``anydesk …`` actions of tools/pc-agent/pc-agent.ps1, run by the real Windows
PowerShell with invented log samples.

The script is only *loaded* (``$NetSentryLoadOnly``). Every path it would look at
is pointed into the test's folder, and every cmdlet that touches services, tasks,
processes or connections is replaced before anything is called: these tests never
see an AnyDesk installed on the machine they run on.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from netsentry.core.pc_agent import parse_anydesk

AGENT = Path(__file__).resolve().parents[1] / "tools" / "pc-agent" / "pc-agent.ps1"
POWERSHELL = shutil.which("powershell.exe") if os.name == "nt" else None
windows = pytest.mark.skipif(POWERSHELL is None, reason="needs Windows PowerShell")

PHONE, OTHER = "100200300", "400500600"          # invented
EXE = r'"C:\Invented\AnyDesk\AnyDesk.exe"'

# Stand-ins for everything outside the test folder. $World is what they act on.
MOCKS = r"""
$ErrorActionPreference = 'Stop'
$NetSentryLoadOnly = $true
. '@AGENT@'
$Box = '@BOX@'
$Log = Join-Path $Box 'agent.log'
$AdData = Join-Path $Box 'ProgramData'
$AdKeyFile = Join-Path $Box 'anydesk.key'
$World = @{ Service = 'Running'; StartMode = 'Auto'; Task = $null; Procs = @(); Calls = @()
            RegisterFails = $false; ReadBackFails = $false; WrongAction = $false
            StopHangs = $false; StartFails = $false; AfterStop = @(); ProcsFail = $false }
function Note([string]$what) { $World.Calls += $what }
function Get-AdProfileRoots { Get-ChildItem (Join-Path $Box 'Users') -Directory -ErrorAction SilentlyContinue | ForEach-Object FullName }
function Start-Sleep { param($Milliseconds, $Seconds) }
function Get-CimInstance { param($ClassName, $Filter, $ErrorAction)
    if ($ClassName -eq 'Win32_Process') { if ($World.ProcsFail) { throw 'no list' }; return $World.Procs }
    if ($ClassName -ne 'Win32_Service') { throw "unexpected $ClassName" }
    if ($World.Service) { [pscustomobject]@{ State = $World.Service; StartMode = $World.StartMode; PathName = '@EXE@ --service' } } }
function Get-Service { param($Name, $ErrorAction)
    if ($Name -cne 'AnyDesk') { throw 'unexpected service' }
    if ($World.Service) { [pscustomobject]@{ Status = $World.Service } } }
function Stop-Service { param($Name, [switch]$Force, [switch]$NoWait, $ErrorAction, $WarningAction)
    Note "stop task=$([bool]$World.Task)"
    if (-not $World.StopHangs) { $World.Service = 'Stopped'; $World.Procs = $World.AfterStop } }
function Start-Service { param($Name, $ErrorAction, $WarningAction)
    Note "start task=$([bool]$World.Task)"
    if ($World.StartFails) { throw 'no' }
    $World.Service = 'Running' }
function New-ScheduledTaskAction { param($Execute, $Argument) [pscustomobject]@{ Execute = $Execute; Arguments = $Argument } }
function New-ScheduledTaskTrigger { param([switch]$Once, $At) [pscustomobject]@{ StartBoundary = ''; Enabled = $true } }
function New-ScheduledTaskSettingsSet { param([switch]$StartWhenAvailable, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries)
    [pscustomobject]@{ Enabled = $true; StartWhenAvailable = [bool]$StartWhenAvailable
        DisallowStartIfOnBatteries = -not $AllowStartIfOnBatteries; StopIfGoingOnBatteries = -not $DontStopIfGoingOnBatteries } }
function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) [pscustomobject]@{ UserId = $UserId } }
function Register-ScheduledTask { param($TaskName, $TaskPath, $Action, $Trigger, $Settings, $Principal, [switch]$Force, $ErrorAction)
    if ($World.RegisterFails) { throw 'refused' }
    Note "register had=$([bool]$World.Task) force=$Force"
    if ($World.WrongAction) { $Action.Arguments = 'start Other' }
    $World.Task = [pscustomobject]@{ Name = $TaskName; State = 'Ready'; Actions = @($Action); Triggers = @($Trigger); Settings = $Settings; Principal = $Principal } }
function Get-ScheduledTask { param($TaskName, $TaskPath, $ErrorAction)
    if ($World.ReadBackFails -or -not $World.Task) { throw 'not found' }
    if ($TaskName -cne $World.Task.Name) { throw 'other task' }
    $World.Task }
function Unregister-ScheduledTask { param($TaskName, $TaskPath, $Confirm, $ErrorAction)
    Note "unregister service=$($World.Service)"; $World.Task = $null }
function Get-NetTCPConnection { param($State, $ErrorAction)
    [pscustomobject]@{ OwningProcess = 10; RemotePort = 443; RemoteAddress = '192.0.2.77' } }
function Get-AdProgram { param($c) @{ Version = '9.8.1'; SignerOk = $true } }
function Proc([int]$id, [string]$rest, [string]$started) {
    [pscustomobject]@{ ProcessId = $id; CommandLine = ('@EXE@ ' + $rest)
        CreationDate = [DateTime]::Parse($started, $AdInv, $AdUtc).ToLocalTime() } }
$Service = Proc 10 '--service' '2026-12-01T00:00:00Z'
$Tray = Proc 11 '--control' '2026-12-01T00:00:00Z'
"""


def line(when: str, component: str, pid: int, module: str, message: str, level="info") -> str:
    """One line as ad.trace has it (2026-12-07 unless a date is given)."""
    if len(when) == 12:
        when = f"2026-12-07 {when}"
    return f"   {level} {when} {component:>10} {pid:>6} {pid + 1:>6} {module:>35} - {message}"


def request(when: str, pid: int, who: str) -> str:
    return line(when, "back", pid, "app.backend_session", f"Incoming session request: {who}")


def started(when: str, pid: int) -> str:
    return line(when, "back", pid, "app.backend_session", "Session started (ok).")


def stopped(when: str, pid: int) -> str:
    return line(when, "back", pid, "app.backend_session", "Session stopped.")


UP = line("08:00:00.000", "lsvc", 11, "anynet.main_relay_conn", "Main relay connection established.")


class Box:
    """A pretend PC in a folder."""

    def __init__(self, root: Path) -> None:
        self.root = root
        (root / "ProgramData").mkdir()
        (root / "Users").mkdir()

    def trace(self, *lines: str, user: str = "one", mtime: float = 1_790_000_000) -> Path:
        folder = self.root / "Users" / user / "AppData" / "Roaming" / "AnyDesk"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "ad.trace"
        path.write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))
        os.utime(path, (mtime, mtime))
        return path

    def connections(self, *rows: str) -> None:
        text = "\r\n".join(rows) + "\r\n"
        (self.root / "ProgramData" / "connection_trace.txt").write_bytes(text.encode("utf-16-le"))

    def conf(self, name: str, text: str) -> None:
        (self.root / "ProgramData" / name).write_bytes(text.encode("utf-8"))

    def run(self, script: str) -> str:
        head = (MOCKS.replace("@AGENT@", str(AGENT)).replace("@BOX@", str(self.root))
                .replace("@EXE@", EXE))
        driver = self.root / "driver.ps1"
        driver.write_text(head + script, encoding="utf-8-sig")
        env = {**os.environ, "SSH_ORIGINAL_COMMAND": ""}
        # A PowerShell 7 parent leaves its module path, which 5.1 cannot load from.
        env.pop("PSModulePath", None)
        proc = subprocess.run(
            [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(driver)], capture_output=True, text=True, encoding="utf-8",
            timeout=120, env=env, stdin=subprocess.DEVNULL)
        assert proc.returncode == 0, proc.stderr + proc.stdout
        return proc.stdout.strip()

    def status(self, *processes: str, setup: str = "") -> dict:
        procs = ", ".join(["$Service", "$Tray", *(f"({p})" for p in processes)])
        return json.loads(self.run(f"$World.Procs = @({procs})\n{setup}\n"
                                   "Out-Json (Invoke-AnyDesk 'anydesk status')"))

    def act(self, *words: str, setup: str = "") -> dict:
        runs = "".join(f"$results += ,(Invoke-AnyDesk '{w}')\n" for w in words)
        return json.loads(self.run(
            f"$results = @()\n{setup}\n{runs}"
            "$until = Get-AdReturn\n"
            "Out-Json ([ordered]@{ results = $results; calls = @($World.Calls); "
            "service = $World.Service; task = [bool]$World.Task; "
            "minutes = $(if ($until) { [int][Math]::Round(($until - [DateTime]::UtcNow).TotalMinutes) }) })"))


@pytest.fixture
def box(tmp_path: Path) -> Box:
    root = tmp_path / "pc"
    root.mkdir()
    return Box(root)


def backend(pid: int, when: str) -> str:
    return f"Proc {pid} '--backend' '2026-12-07T{when}Z'"


# ─── the script as a text (everywhere) ──────────────────────────

def test_the_script_is_ascii_with_lf_and_never_calls_or_writes_anydesk() -> None:
    raw = AGENT.read_bytes()
    assert raw.isascii() and b"\r" not in raw
    text = raw.decode("ascii")
    part = text[text.index("= AnyDesk ="):text.index("NetSentryLoadOnly")]
    code = "\n".join(ln for ln in part.splitlines() if not ln.lstrip().startswith("#"))
    for forbidden in ("Set-Content", "Out-File", "Add-Content", "Remove-Item", "Set-Service",
                      "Stop-Process", "Invoke-Expression", "Start-Process", "Copy-Item",
                      "--get-", "--stop", "--set-password"):
        assert forbidden not in code, forbidden
    assert re.findall(r"WriteAllBytes\((.*?),", code) == ["$tmp"]       # only the agent's own key
    for word in ("anydesk status", "anydesk off 30", "anydesk off 120", "anydesk on"):
        assert f"'{word}'" in text.split("$HaveCore", 1)[0]             # on the fixed list


# ─── the list ───────────────────────────────────────────────────

@windows
def test_only_the_four_exact_words_are_on_the_list(box: Box) -> None:
    words = ["anydesk status", "anydesk off 30", "anydesk off 120", "anydesk on",
             "Anydesk status", "anydesk off 31", "anydesk off", "anydesk  on", "anydesk on x",
             "anydesk off 30; x", "ANYDESK ON"]
    out = box.run("Out-Json @(" + ", ".join(f"($Allowed -ccontains '{w}')" for w in words) + ")")
    assert json.loads(out) == [True] * 4 + [False] * 7


# ─── sessions ───────────────────────────────────────────────────

@windows
def test_active_needs_a_start_without_an_end_and_its_live_process(box: Box) -> None:
    box.trace(UP, request("12:00:00.100", 50, f"Phone ({PHONE})"), started("12:00:02.000", 50))
    box.connections(f"Incoming    2026-12-07, 12:00    Token    {PHONE}    {PHONE}")
    data = box.status(backend(50, "12:00:00"))
    assert data["schema"] == "netsentry.anydesk/1" and data["trace"] == "ok"
    assert data["install"] == "service" and data["running"] is True and data["online"] is True
    assert data["active"] == [{"dir": "in", "peer": PHONE, "alias": "Phone",
                               "since": "2026-12-07T12:00:02Z", "auth": "token"}]
    assert data["recent"] == [] and data["unexplained"] is None and data["processes"] == 3
    st = parse_anydesk(data)                               # both sides agree on the format
    assert st.active and st.active[0].peer == PHONE and st.version == "9.8.1"

    dead = box.status()                                    # the process is gone: a crash
    assert dead["active"] == []
    assert [(s["peer"], s["end"]) for s in dead["recent"]] == [(PHONE, None)]

    reused = box.status(backend(50, "12:30:00"))           # its id now belongs to a newer process
    assert reused["active"] is None and reused["unexplained"] == "backend"


@windows
def test_a_live_backend_without_a_readable_start_is_never_nobody(box: Box) -> None:
    box.trace(UP, request("12:00:00.000", 50, f"Phone ({PHONE})"))
    data = box.status(backend(50, "12:00:00"))
    assert data["trace"] == "ok" and data["active"] is None and data["unexplained"] == "backend"
    unknown = box.status("Proc 51 '--something-new' '2026-12-07T12:00:00Z'")
    assert unknown["active"] is None and unknown["unexplained"] == "other"
    hidden = box.status(setup="$World.Procs += [pscustomobject]@{ ProcessId = 52; CommandLine = $null; "
                              "CreationDate = $null }")
    assert hidden["active"] is None
    unlisted = box.status(setup="$World.ProcsFail = $true")
    assert unlisted["active"] is None and unlisted["processes"] is None
    assert box.status()["active"] == []                    # readable log, no such process


@windows
def test_a_portable_copys_processes_only_count_as_quiet_for_the_reporter(box: Box) -> None:
    box.trace(UP)
    portable = ("Proc 51 '--local-service' '2026-12-07T12:00:00Z'",
                "Proc 52 '--local-control' '2026-12-07T12:00:00Z'")
    here = box.status(*portable)
    assert here["active"] is None and here["unexplained"] == "other"       # as it always was
    there = box.status(*portable, setup="$AdPortable = $true")
    assert there["active"] == [] and there["unexplained"] is None
    unread = box.status(*portable, setup="$AdPortable = $true; $World.Procs += [pscustomobject]@{ "
                                         "ProcessId = 53; CommandLine = $null; CreationDate = $null }")
    assert unread["active"] is None and unread["unexplained"] == "other"


@windows
def test_version_and_signer_of_a_portable_copy_come_from_what_runs(box: Box) -> None:
    box.trace(UP)
    setup = ("$AdPortable = $true; $World.Service = ''; $n = 0\n"
             "$World.Procs = @('C:\\a\\AnyDesk.exe', 'C:\\b\\AnyDesk.exe', $null | ForEach-Object { $n++; "
             "[pscustomobject]@{ ProcessId = $n; CommandLine = 'AnyDesk.exe'; ExecutablePath = $_ } })\n"
             "function Get-AdProgram($c) { @{ Version = '9.8.2'; SignerOk = ($c -notmatch 'BAD') } }\n")
    good = box.status(setup=setup)
    assert (good["install"], good["version"], good["signer_ok"]) == ("portable", "9.8.2", True)
    assert box.status(setup=setup.replace("BAD", "b.AnyDesk"))["signer_ok"] is False
    closed = box.status(setup=setup + "$World.Procs = @()")
    assert closed["version"] is None and closed["signer_ok"] is None and closed["running"] is False


@windows
def test_ends_without_a_start_and_one_acceptance_with_two_backends(box: Box) -> None:
    box.trace(
        UP, stopped("09:00:00.000", 40), stopped("09:00:05.000", 41),       # attempts only
        request("12:00:00.000", 50, f"Phone ({PHONE})"), stopped("12:00:04.000", 50),
        started("12:00:05.000", 60), stopped("12:15:05.000", 60),
        # started and closed within one second, the end written first
        request("13:00:00.000", 70, f"Phone ({PHONE})"),
        stopped("13:00:01.100", 70), started("13:00:01.200", 70))
    data = box.status()
    assert data["active"] == []
    assert [(s["peer"], s["start"], s["end"]) for s in data["recent"]] == [
        (PHONE, "2026-12-07T13:00:01Z", "2026-12-07T13:00:01Z"),
        (PHONE, "2026-12-07T12:00:05Z", "2026-12-07T12:15:05Z")]


@windows
def test_two_starts_with_one_end(box: Box) -> None:
    box.trace(UP, request("12:00:00.000", 50, f"Phone ({PHONE})"), started("12:00:01.000", 50),
              request("12:01:00.000", 60, f"Other ({OTHER})"), started("12:01:01.000", 60),
              stopped("12:05:00.000", 50))
    data = box.status(backend(60, "12:01:00"))
    assert [s["peer"] for s in data["active"]] == [OTHER]
    assert [(s["peer"], s["end"]) for s in data["recent"]] == [(PHONE, "2026-12-07T12:05:00Z")]
    # The same process twice: the one end cannot say that both are over.
    box.trace(UP, request("12:00:00.000", 50, f"Phone ({PHONE})"), started("12:00:01.000", 50),
              started("12:01:01.000", 50), stopped("12:05:00.000", 50))
    same = box.status(backend(50, "12:00:00"))
    assert same["active"] is None and same["unexplained"] == "backend"


@windows
def test_two_possible_visitors_give_no_peer_instead_of_a_guess(box: Box) -> None:
    box.trace(UP, request("12:00:00.000", 50, f"Phone ({PHONE})"),
              request("12:00:01.000", 51, f"Other ({OTHER})"), started("12:00:05.000", 60))
    data = box.status(backend(60, "12:00:04"))
    assert [(s["peer"], s["auth"]) for s in data["active"]] == [(None, None)]
    # A request of the process itself that cannot be read is not replaced by a neighbour's.
    box.trace(UP, request("12:00:00.000", 50, f"Phone ({PHONE})"),
              request("12:00:01.000", 60, "someone without an id"), started("12:00:05.000", 60))
    assert box.status(backend(60, "12:00:00"))["active"][0]["peer"] is None


@windows
def test_outgoing_sessions_are_listed_as_outgoing(box: Box) -> None:
    box.trace(UP, line("12:00:00.000", "lsvc", 11, "app.service",
                       f"Received outgoing connection request for address {OTHER}"),
              line("12:00:03.000", "front", 30, "app.frontend_session", "Session started."),
              line("12:09:03.000", "front", 30, "app.frontend_session", "Session stopped."))
    data = box.status()
    assert [(s["dir"], s["peer"], s["end"]) for s in data["recent"]] == [
        ("out", OTHER, "2026-12-07T12:09:03Z")]


# ─── hostile and odd input ──────────────────────────────────────

@windows
def test_hostile_alias_long_line_and_planted_files(box: Box) -> None:
    evil = f"<b>x</b> ({PHONE}) \u202e$(whoami) `n;&| " + "A" * 300
    box.trace(UP, request("12:00:00.000", 50, f"{evil} ({OTHER})"),
              line("12:00:00.500", "back", 50, "app.backend_session", "B" * 50_000),
              request("12:00:00.600", 50, "C" * 5_000 + f" ({PHONE})"),
              started("12:00:01.000", 50))
    (box.root / "ProgramData" / "connection_trace.txt").write_bytes(
        os.urandom(3_000_000) + f"Incoming 2026-12-07, 12:00 SECRETWORD {OTHER} x\n".encode())
    box.conf("system.conf", "=\n" + "x" * 100_000 + "\nad.security.acl_enabled=maybe\nno equals\n")
    data = box.status(backend(50, "12:00:00"))
    (only,) = data["active"]
    assert only["peer"] == OTHER and only["auth"] is None  # the id at the end counts, not the name's
    assert len(only["alias"]) <= 40 and not set(only["alias"]) & set("<>$`;&|()\u202e")
    raw = json.dumps(data)
    assert "SECRETWORD" not in raw and "BBBB" not in raw and "xxxx" not in raw
    assert len(raw) < 4_000 and data["settings"]["acl"] is None


@windows
def test_a_log_that_does_not_fit_is_not_known(box: Box) -> None:
    missing = box.status()
    assert missing["trace"] == "missing" and missing["active"] is None
    box.trace(*(f"2031/01/01 new format, line {i}" for i in range(50)))
    changed = box.status()
    assert changed["trace"] == "unfamiliar" and changed["active"] is None
    path = box.trace(UP)
    locked = box.status(setup=f"$hold = [IO.File]::Open('{path}', 'Open', 'Read', 'None')")
    assert locked["trace"] == "unreadable" and locked["active"] is None
    # Nothing of AnyDesk runs: then it is really nobody, log or not.
    off = box.status(setup="$World.Procs = @(); $World.Service = 'Stopped'")
    assert off["active"] == [] and off["running"] is False and off["processes"] == 0


@windows
def test_two_profiles_newest_first_and_links_are_not_followed(box: Box) -> None:
    box.trace(*(f"old format {i}" for i in range(20)), user="old", mtime=1_700_000_000)
    box.trace(UP, request("12:00:00.000", 50, f"Phone ({PHONE})"), started("12:00:01.000", 50),
              user="new")
    data = box.status(backend(50, "12:00:00"))
    assert data["trace"] == "ok" and [s["peer"] for s in data["active"]] == [PHONE]
    # A junction in place of the AnyDesk folder: that profile has no log.
    target = box.root / "Users" / "new" / "AppData" / "Roaming" / "AnyDesk"
    roaming = box.root / "Users" / "linked" / "AppData" / "Roaming"
    roaming.mkdir(parents=True)
    out = box.run(f"New-Item -ItemType Junction -Path '{roaming}\\AnyDesk' -Value '{target}' | Out-Null\n"
                  "Out-Json @(Get-AdTraceFiles | ForEach-Object { $_.FullName })")
    assert [Path(p).parts[-5] for p in json.loads(out)] == ["new", "old"]


@windows
def test_only_the_end_of_a_large_log_is_read(box: Box) -> None:
    filler = line("11:00:00.000", "lsvc", 11, "anynet.relay", "still here")
    box.trace(request("10:00:00.000", 50, f"Phone ({PHONE})"), started("10:00:01.000", 50),
              *[filler] * 25_000)
    data = box.status(backend(50, "10:00:00"))
    assert data["trace"] == "ok" and data["active"] is None      # its start is out of sight


@windows
def test_how_a_visitor_was_let_in(box: Box) -> None:
    box.trace(UP, *(x for i, pid in enumerate((50, 51, 52, 53)) for x in (
        request(f"1{i}:00:00.000", pid, f"Phone ({PHONE})"), started(f"1{i}:00:01.000", pid),
        stopped(f"1{i}:10:00.000", pid))))
    box.connections(f"Incoming    2026-12-07, 10:00    User    {PHONE}    {PHONE}",
                    f"Incoming    2026-12-07, 11:00    Passwd    {PHONE}    {PHONE}",
                    f"Incoming    2026-12-07, 12:00    Magic    {PHONE}    {PHONE}",
                    f"Incoming    2026-12-07, 13:00    REJECTED    {PHONE}    {PHONE}",
                    f"Incoming    2026-12-07, 13:00    Token    {OTHER}    {OTHER}")
    assert [s["auth"] for s in box.status()["recent"]] == [None, None, "password", "user"]


# ─── settings ───────────────────────────────────────────────────

INVENTED = "ab" * 16
CONF = (f"ad.security.permission_profiles._unattended_access.pwd={INVENTED}\n"
        f"ad.security.permission_profiles._unattended_access.salt={INVENTED}\n"
        "ad.security.permission_profiles._full_access.pwd=\n"
        "ad.security.interactive_access=2\nad.anynet.direct=false\n"
        f"ad.security.acl_enabled=true\nad.security.acl_list={PHONE};{OTHER}\n")


@windows
def test_settings_are_facts_and_one_fingerprint(box: Box) -> None:
    box.trace(UP)
    box.conf("system.conf", CONF + "ad.anynet.last_relay=one\n")
    box.conf("service.conf", "ad.anynet.pkey=PRIVATE\n")
    first = box.status()
    settings = first["settings"]
    assert settings["acl"] is True and settings["acl_count"] == 2
    assert settings["interactive"] == "never" and settings["direct"] == "off"
    assert settings["password_profiles"] == ["_unattended_access"]
    assert re.fullmatch(r"[0-9a-f]{64}", settings["fingerprint"])
    raw = json.dumps(first)
    assert INVENTED not in raw and "PRIVATE" not in raw and PHONE not in raw
    assert (box.root / "anydesk.key").stat().st_size == 32

    box.conf("system.conf", CONF + "ad.anynet.last_relay=two\n")        # AnyDesk's own rewriting
    assert box.status()["settings"] == settings
    box.conf("system.conf", CONF.replace(f"pwd={INVENTED}", "pwd=ffff"))  # another password
    changed = box.status()["settings"]
    assert changed["fingerprint"] != settings["fingerprint"]
    assert {**changed, "fingerprint": 0} == {**settings, "fingerprint": 0}

    (box.root / "anydesk.key").write_bytes(b"short")
    assert box.status()["settings"]["fingerprint"] is None
    box.conf("system.conf", "")                                         # being rewritten
    assert box.status()["settings"] is None


@windows
def test_missing_settings_mean_default_not_off(box: Box) -> None:
    box.trace(UP)
    box.conf("system.conf", "ad.other=1\n")
    s = box.status()["settings"]
    assert s["acl"] is None and s["interactive"] == "default" and s["direct"] == "default"
    assert s["password_profiles"] == []


# ─── off and on ─────────────────────────────────────────────────

@windows
def test_off_sets_up_the_way_back_first_and_replaces_it_in_one_step(box: Box) -> None:
    r = box.act("anydesk off 30", "anydesk off 120", setup="$World.Procs = @($Service, $Tray)")
    assert [x["ok"] for x in r["results"]] == [True, True]
    assert r["calls"][:2] == ["register had=False force=True", "stop task=True"]
    assert r["calls"][2] == "register had=True force=True"
    assert not any(c.startswith("unregister") for c in r["calls"])
    assert r["service"] == "Stopped" and r["task"] and r["minutes"] == 120
    assert r["results"][0]["left"] == 0 and r["results"][0]["session_left"] is False
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", r["results"][1]["off_until"])


@windows
@pytest.mark.parametrize("problem", ["RegisterFails", "ReadBackFails", "WrongAction"])
def test_without_a_checked_way_back_nothing_is_stopped(box: Box, problem: str) -> None:
    r = box.act("anydesk off 30", setup=f"$World.Procs = @($Service); $World.{problem} = $true")
    (result,) = r["results"]
    assert result["ok"] is False and result["reason"] == "no_task" and result["running"] is True
    assert r["service"] == "Running" and not any(c.startswith("stop") for c in r["calls"])


@windows
def test_a_second_off_that_fails_keeps_a_way_back(box: Box) -> None:
    kept = box.act("anydesk off 30", "anydesk off 120", setup="""
        function Stop-Service { param($Name, [switch]$Force, [switch]$NoWait, $ErrorAction, $WarningAction)
            $World.Service = 'Stopped'; $World.RegisterFails = $true }""")
    assert [x["ok"] for x in kept["results"]] == [True, False]
    assert kept["service"] == "Stopped" and kept["task"] and kept["minutes"] == 30
    lost = box.act("anydesk off 30", "anydesk off 120", setup="""
        function Stop-Service { param($Name, [switch]$Force, [switch]$NoWait, $ErrorAction, $WarningAction)
            $World.Service = 'Stopped' }
        function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel)
            if ($World.Task) { $World.ReadBackFails = $true }; [pscustomobject]@{ UserId = $UserId } }""")
    assert lost["results"][1]["ok"] is False and lost["service"] == "Running"


@windows
def test_a_service_that_does_not_stop_is_started_again(box: Box) -> None:
    r = box.act("anydesk off 30", setup="""
        function Stop-Service { param($Name, [switch]$Force, [switch]$NoWait, $ErrorAction, $WarningAction)
            $World.Service = 'StopPending' }""")
    (result,) = r["results"]
    assert result["ok"] is False and result["reason"] == "not_stopped"
    assert r["service"] == "Running" and not r["task"]
    stuck = box.act("anydesk off 30", setup="""$World.StartFails = $true
        function Stop-Service { param($Name, [switch]$Force, [switch]$NoWait, $ErrorAction, $WarningAction)
            $World.Service = 'StopPending' }""")
    assert stuck["results"][0]["ok"] is False and stuck["task"]          # the way back stays


@windows
def test_off_reports_what_still_runs_and_refuses_what_could_not_come_back(box: Box) -> None:
    r = box.act("anydesk off 30", setup="$World.AfterStop = @($Tray, "
                                        "(Proc 50 '--backend' '2026-12-07T12:00:00Z'))")
    assert r["results"][0]["ok"] and r["results"][0]["left"] == 2
    assert r["results"][0]["session_left"] is True
    disabled = box.act("anydesk off 30", setup="$World.StartMode = 'Disabled'")
    assert disabled["results"][0]["reason"] == "disabled" and disabled["calls"] == []
    none = box.act("anydesk off 30", "anydesk on", setup="$World.Service = ''")
    assert [x["reason"] for x in none["results"]] == ["no_service", "no_service"]


@windows
def test_on_starts_and_checks_before_the_task_goes(box: Box) -> None:
    r = box.act("anydesk off 30", "anydesk on")
    assert r["results"][1]["ok"] and r["results"][1]["off_until"] is None
    assert r["calls"][-2:] == ["start task=True", "unregister service=Running"] and not r["task"]
    fails = box.act("anydesk off 30", "anydesk on", setup="$World.StartFails = $true")
    assert fails["results"][1]["reason"] == "not_started" and fails["task"]


@windows
def test_the_agent_log_has_no_peer_id(box: Box) -> None:
    box.trace(UP, request("12:00:00.000", 50, f"Phone ({PHONE})"), started("12:00:01.000", 50))
    box.run(f"$World.Procs = @($Service, ({backend(50, '12:00:00')}))\n"
            "Invoke-AnyDesk 'anydesk status' | Out-Null\nInvoke-AnyDesk 'anydesk off 30' | Out-Null")
    log = (box.root / "agent.log").read_text(encoding="utf-8-sig")
    assert "anydesk off 30 -> ok=True" in log and PHONE not in log and "Phone" not in log


@windows
@pytest.mark.parametrize("subject, ok", [
    ("CN=AnyDesk Software GmbH, O=AnyDesk Software GmbH, L=Stuttgart, C=DE", True),
    ("CN=AnyDesk Software GmbH, O=Somebody Else, C=DE", False),
    ("CN=x, O=AnyDesk Software GmbH Helpers, C=DE", False),
])
def test_version_and_signer_of_the_program(box: Box, subject: str, ok: bool) -> None:
    got = json.loads(box.run(
        f". '{AGENT}'\n"                        # the real Get-AdProgram again
        "function Get-Item { param($LiteralPath, $ErrorAction) [pscustomobject]@{ VersionInfo = "
        "[pscustomobject]@{ ProductVersion = '9.8'; FileVersion = '9.8.1' } } }\n"
        "function Get-AuthenticodeSignature { param($LiteralPath, $ErrorAction) [pscustomobject]@{ "
        f"Status = 'Valid'; SignerCertificate = [pscustomobject]@{{ Subject = '{subject}' }} }} }}\n"
        f"Out-Json (Get-AdProgram '{EXE} --service')"))
    assert got == {"Version": "9.8.1", "SignerOk": ok}

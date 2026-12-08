"""tools/backup-key, run by the real Windows PowerShell and the real age, with keys made
for the test.

Each run gets a window station of its own (ALONE): Windows keeps one clipboard for each,
so the clipboard of whoever runs the tests is never touched and no window is seen.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

import pytest

from age_kit import AGE, KEYGEN, new_pair, real_age
from test_pc_agent_anydesk import AGENT, POWERSHELL, windows

TOOL = AGENT.parents[1] / "backup-key"
SCRIPTS = ("age.ps1", "new-key.ps1", "open-backup.ps1")
MADE = 1_796_000_000

# Starts the program in its arguments in a window station and desktop of its own.
ALONE = """
import ctypes, subprocess, sys
from ctypes import wintypes as w
class Startup(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("r", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                ("x", w.DWORD * 7), ("flags", w.DWORD), ("show", w.WORD), ("cb2", w.WORD),
                ("r2", w.LPVOID), ("std", w.HANDLE * 3)]
class Process(ctypes.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("ids", w.DWORD * 2)]
u, k = ctypes.WinDLL("user32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
u.CreateWindowStationW.restype = u.CreateDesktopW.restype = k.GetStdHandle.restype = w.HANDLE
u.CreateWindowStationW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID]
u.CreateDesktopW.argtypes = [w.LPCWSTR, w.LPVOID, w.LPVOID, w.DWORD, w.DWORD, w.LPVOID]
u.SetProcessWindowStation.argtypes = [w.HANDLE]
u.GetUserObjectInformationW.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, w.LPVOID]
k.SetHandleInformation.argtypes = [w.HANDLE, w.DWORD, w.DWORD]
k.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
k.GetExitCodeProcess.argtypes = [w.HANDLE, w.LPVOID]
def sure(ok):
    if not ok: raise ctypes.WinError(ctypes.get_last_error())
    return ok
station = sure(u.CreateWindowStationW(None, 0, 0x37F, None))
name, need = ctypes.create_unicode_buffer(200), w.DWORD()
sure(u.GetUserObjectInformationW(station, 2, name, 400, ctypes.byref(need)))
sure(u.SetProcessWindowStation(station))
sure(u.CreateDesktopW("tests", None, None, 0, 0x1FF, None))
start, made = Startup(desktop=name.value + chr(92) + "tests", flags=0x100), Process()
start.cb = ctypes.sizeof(start)
for i, n in enumerate((-10, -11, -12)):
    start.std[i] = k.GetStdHandle(n & 0xFFFFFFFF)
    k.SetHandleInformation(start.std[i], 1, 1)
line = ctypes.create_unicode_buffer(subprocess.list2cmdline(sys.argv[1:]))
sure(k.CreateProcessW(None, line, None, None, True, 0x08000000, None, None, ctypes.byref(start), ctypes.byref(made)))
k.WaitForSingleObject(made.process, 0xFFFFFFFF)
code = w.DWORD()
k.GetExitCodeProcess(made.process, ctypes.byref(code))
sys.exit(code.value & 0x7FFFFFFF)
"""

HEAD = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
Add-Type -Namespace T -Name U -MemberDefinition @'
[DllImport("user32.dll")] public static extern IntPtr GetProcessWindowStation();
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern bool GetUserObjectInformation(IntPtr h, int i, System.Text.StringBuilder s, int n, out int need);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern uint RegisterClipboardFormat(string n);
[DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr h);
[DllImport("user32.dll")] public static extern bool CloseClipboard();
[DllImport("user32.dll")] public static extern bool EmptyClipboard();
[DllImport("user32.dll")] public static extern IntPtr GetClipboardData(uint f);
[DllImport("kernel32.dll")] public static extern IntPtr GlobalLock(IntPtr h);
[DllImport("kernel32.dll")] public static extern bool GlobalUnlock(IntPtr h);
'@
$name = New-Object Text.StringBuilder 200; $need = 0
[void][T.U]::GetUserObjectInformation([T.U]::GetProcessWindowStation(), 2, $name, 400, [ref]$need)
if (-not "$name" -or "$name" -eq 'WinSta0') { throw "this is the real clipboard: '$name'" }
# Windows may hand out the station of an earlier run again, with what was left in it.
if ([T.U]::OpenClipboard([IntPtr]::Zero)) { [void][T.U]::EmptyClipboard(); [void][T.U]::CloseClipboard() }
function Out-Json($value) { $value | ConvertTo-Json -Depth 6 -Compress }
"""
NEW_KEY = HEAD + "$NewKeyLoadOnly = $true\n. '@TOOL@\\new-key.ps1'\n"
OPEN = HEAD + "$OpenBackupLoadOnly = $true\n. '@TOOL@\\open-backup.ps1'\n"


class Bench:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.secret, self.public = new_pair()

    def run(self, script: str, secret: str | None = None) -> Any:
        """The key goes in on standard input, and must come out nowhere."""
        driver = self.root / "driver.ps1"
        head = script.replace("@TOOL@", str(TOOL)).replace("@AGE@", str(AGE)) \
            .replace("@KEYGEN@", str(KEYGEN)).replace("@HERE@", str(self.root))
        driver.write_text(head, encoding="utf-8-sig")
        env = {k: v for k, v in os.environ.items() if k != "PSModulePath"}
        proc = subprocess.run([sys.executable, "-c", ALONE, str(POWERSHELL), "-NoProfile",
                               "-ExecutionPolicy", "Bypass", "-File", str(driver)], capture_output=True, text=True, encoding="utf-8",
                              input=(secret or self.secret) + "\n", env=env, timeout=180)
        assert proc.returncode == 0, proc.stderr + proc.stdout
        said = proc.stdout + proc.stderr
        assert self.secret not in said and not re.search("AGE-SECRET-" + "KEY-1[A-Z0-9]", said)
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def no_key_on_disk(self) -> None:
        for path in self.root.rglob("*"):
            if path.is_file():
                assert b"AGE-SECRET-" + b"KEY-1" not in path.read_bytes(), path

    def encrypt(self, plain: bytes, name: str = "netsentry-2026-12-07T090000Z.age") -> Path:
        path = self.root / name
        path.write_bytes(subprocess.run([str(AGE), "-r", self.public], input=plain,
                                        capture_output=True, check=True).stdout)
        return path


@pytest.fixture
def bench(tmp_path: Path) -> Bench:
    return Bench(tmp_path)


def archive(files: dict[str, bytes], kind: bytes = tarfile.REGTYPE) -> bytes:
    """As self_backup writes it."""
    raw, out = io.BytesIO(), io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.type = len(data), MADE + 0.25, kind   # type: ignore[assignment]
            tar.addfile(info, io.BytesIO(data))
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=MADE) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


LONG = "state/lan/" + "d" * 120 + "/Κουζίνα.json"
FILES = {"config/config.yaml": b"plugins: []\n", "config/secrets.enc": b"e" * 700,
         "config/secrets.key": b"k" * 44, "state/anydesk/state.json": b"{}", LONG: b"[1]" * 1000,
         "state/lan/AA:BB.json": b"mac", "state/lan/Same": b"1", "state/lan/same": b"2",
         "state/empty/x": b"", "also/home.tar.gz": archive({"app/.storage/a": b"x" * 2000})}


# ─── the scripts as text (everywhere) ───────────────────────────

def test_the_scripts_are_ascii_with_lf_and_never_download_or_print_a_key() -> None:
    for name in SCRIPTS:
        raw = (TOOL / name).read_bytes()
        assert raw.isascii() and b"\r" not in raw, name
        code = "\n".join(ln for ln in raw.decode().splitlines() if not ln.lstrip().startswith("#"))
        for forbidden in ("Invoke-WebRequest", "WebClient", "Invoke-Expression", "iex ", "Set-Clipboard",
                          "WriteAllText", "Set-Content", "Out-File", "Add-Content", "Start-Transcript"):
            assert forbidden not in code, (name, forbidden)
        for line in code.splitlines():
            if re.search(r"Write-(Host|Output|Verbose)|Popup|Start-Process", line):
                assert not re.search(r"\.Key\b", line), line


# ─── new-key.ps1 ────────────────────────────────────────────────

@windows
@real_age
def test_a_new_key_is_the_classic_kind_and_its_two_halves_fit(bench: Bench) -> None:
    got = bench.run(NEW_KEY + r"""
$b = @{}; $why = New-NkKey '@KEYGEN@' $b
$plain = @{ Key = $b.Key }
[IO.File]::WriteAllBytes('@HERE@\x.age', [byte[]]@())
$to = Start-Process '@AGE@' "-r $($b.Public) -o `"@HERE@\x.age`" `"@HERE@\driver.ps1`"" -Wait -PassThru -WindowStyle Hidden
$code = Invoke-KyAge '@AGE@' "-d -i - `"@HERE@\x.age`"" $plain
Out-Json @($why, $b.Public, $b.Key.Length, $code, ($plain.Out.Length -eq (Get-Item '@HERE@\driver.ps1').Length))""")
    assert got[0] == "" and re.fullmatch(r"age1[a-z0-9]{58}", got[1])
    assert got[2:] == [74, 0, True]
    bench.no_key_on_disk()


@windows
@real_age
def test_an_older_or_a_different_keygen(bench: Bench) -> None:
    """An old one does not know -pq; one that only makes post-quantum keys is refused."""
    got = bench.run(NEW_KEY + r"""
$real = ${function:Invoke-KyAge}; $script:asked = @(); $script:mode = 'old'
function Invoke-KyAge([string]$exe, [string]$arguments, $box, [scriptblock]$pump) {
    $script:asked += $arguments
    if ($arguments -eq '-pq=false' -and $mode -eq 'old') { $box.Out = New-Object IO.MemoryStream; return 2 }
    if ($arguments -eq '-y') { return (& $real $exe $arguments $box $pump) }
    return (& $real $exe $(if ($mode -eq 'old') { '-pq=false' } else { '-pq' }) $box $pump)
}
$b = @{}; $r = @((New-NkKey '@KEYGEN@' $b), [bool]$b.Key, ($asked -join ','))
$mode = 'new'; $b = @{}; $r += (New-NkKey '@KEYGEN@' $b), [bool]$b.Key
Out-Json $r""")
    assert got[:3] == ["", True, "-pq=false,,-y"]
    assert "another kind of key" in got[3] and got[4] is False


@windows
def test_the_three_steps(bench: Bench) -> None:
    got = bench.run(NEW_KEY + rf"""
$ui = New-NkWindow; $ui.Box.Key = [Console]::In.ReadLine(); $ui.Box.Public = '{bench.public}'
$key = $ui.Box.Key; $r = [ordered]@{{}}
$r.before = @($ui.Saved.IsEnabled, $ui.Shown.Text, [Windows.Clipboard]::ContainsText())
Invoke-NkCopy $ui
$r.copied = ([Windows.Clipboard]::GetText() -ceq $key); $r.timer = $ui.Timer.IsEnabled
# As another program sees the clipboard: the marks are there, and say "no".
[void][T.U]::OpenClipboard([IntPtr]::Zero)
$r.marks = @('ExcludeClipboardContentFromMonitorProcessing', 'CanIncludeInClipboardHistory', 'CanUploadToCloudClipboard' | ForEach-Object {{
    $h = [T.U]::GetClipboardData([T.U]::RegisterClipboardFormat($_)); if ($h -eq [IntPtr]::Zero) {{ 'missing' }}
    else {{ [Runtime.InteropServices.Marshal]::ReadInt32([T.U]::GlobalLock($h)); [void][T.U]::GlobalUnlock($h) }} }})
[void][T.U]::CloseClipboard()
Invoke-NkExpire $ui
$r.expired = @([Windows.Clipboard]::ContainsText(), $ui.CopyText.Text, $ui.Timer.IsEnabled)
Invoke-NkCopy $ui; [Windows.Clipboard]::SetText('mine'); Invoke-NkExpire $ui
$r.others = [Windows.Clipboard]::GetText()
Invoke-NkShow $ui; $r.shown = ($ui.Shown.Text -ceq $key); Invoke-NkShow $ui; $r.hidden = $ui.Shown.Text
Invoke-NkShow $ui; Invoke-NkCopy $ui; Invoke-NkSaved $ui
$r.paste = @([Windows.Clipboard]::ContainsText(), $ui.Shown.Text, "$($ui.PagePaste.Visibility)")
Invoke-NkCheck $ui; $r.empty = $ui.PasteText.Text
$ui.Pasted.Password = $key.Substring(1); Invoke-NkCheck $ui
$r.wrong = @($ui.PasteText.Text, $ui.Pasted.Password, $ui.Public.Text, "$($ui.PageDone.Visibility)")
$ui.Pasted.Password = " $key "; Invoke-NkCheck $ui
$r.done = @($ui.Proved, $ui.Public.Text, "$($ui.PageDone.Visibility)", [bool]$ui.Box.Key, $ui.Pasted.Password)
Out-Json $r""")
    assert got["before"] == [False, "", False]
    assert got["copied"] is True and got["timer"] is True and got["marks"] == [0, 0, 0]
    assert got["expired"][0] is False and "left the clipboard" in got["expired"][1]
    assert got["others"] == "mine" and got["shown"] is True and got["hidden"] == ""
    assert got["paste"] == [False, "", "Visible"]           # only KeePassXC has it now
    assert "first" in got["empty"] and "not the key" in got["wrong"][0]
    assert got["wrong"][1:] == ["", "", "Collapsed"]        # no public key before the proof
    assert got["done"] == [True, bench.public, "Visible", False, ""]


@windows
def test_closing_the_window_takes_the_key_along(bench: Bench) -> None:
    got = bench.run(NEW_KEY + r"""
$ui = New-NkWindow; $ui.Box.Key = [Console]::In.ReadLine()
Invoke-NkCopy $ui; Invoke-NkShow $ui; Invoke-NkClosed $ui
Out-Json @([Windows.Clipboard]::ContainsText(), [bool]$ui.Box.Key, $ui.Shown.Text, $ui.Timer.IsEnabled)""")
    assert got == [False, False, "", False]


@windows
@real_age
def test_the_key_is_never_on_a_command_line(bench: Bench) -> None:
    """What every process of the run was started with, as Windows lists it."""
    path = bench.encrypt(archive(FILES))
    got = bench.run(OPEN + rf"""
$real = [Diagnostics.Process]; $script:seen = @()
$b = @{{ Key = [Console]::In.ReadLine() }}; $key = $b.Key
$look = {{ $script:seen += @(Get-CimInstance Win32_Process -Filter "Name='age.exe'" | ForEach-Object CommandLine) }}
$inner = ${{function:Invoke-KyAge}}
$why = Open-ObCopy '@AGE@' '{path}' $b $look
$all = "$([Environment]::CommandLine) $($seen -join ' ') $((Get-ChildItem env: | ForEach-Object Value) -join ' ')"
Out-Json @($why, $all.Contains($key))""")
    assert got == ["", False]
    bench.no_key_on_disk()


@windows
def test_where_the_programs_are_looked_for(bench: Bench) -> None:
    package = bench.root / "Microsoft/WinGet/Packages/FiloSottile.age_Source_x/age"
    package.mkdir(parents=True)
    (package / "age.exe").write_bytes(b"")
    (bench.root / "bin").mkdir()
    got = bench.run(OPEN + r"""
$env:Path = '@HERE@\bin'; $env:ProgramFiles = $env:LOCALAPPDATA = '@HERE@\none'
$r = @([string](Find-KyProgram 'age.exe'))
$env:LOCALAPPDATA = '@HERE@'; $r += (Find-KyProgram 'age.exe')
[IO.File]::WriteAllBytes('@HERE@\bin\age.exe', [byte[]]@()); $r += (Find-KyProgram 'age.exe')
Out-Json $r""")
    assert got == ["", str(package / "age.exe"), str(bench.root / "bin" / "age.exe")]


# ─── open-backup.ps1 ────────────────────────────────────────────

CHECK = OPEN + r"""
$ui = New-ObWindow; $ui.File.Text = '@FILE@'; $ui.Key.Password = [Console]::In.ReadLine()
Invoke-ObCheck $ui '@AGE@'
$page = @('PageChoose', 'PageResult', 'PageUnpacked' | Where-Object { "$($ui[$_].Visibility)" -eq 'Visible' })
$lines = @($ui.Lines.Children | ForEach-Object { $_.Text })
"""
SAY = ("Out-Json ([ordered]@{ page = $page[0]; text = $ui.Text.Text; verdict = $ui.Verdict.Text; "
       "made = $ui.Made.Text; lines = $lines; key = [bool]$ui.Box.Key; field = [bool]$ui.Key.Password })")


@windows
@real_age
def test_only_checking_says_what_is_in_it_and_leaves_nothing(bench: Bench) -> None:
    path = bench.encrypt(archive(FILES))
    before = {p for p in bench.root.rglob("*")} | {bench.root / "driver.ps1"}
    got = bench.run(CHECK.replace("@FILE@", str(path)) + SAY)
    assert got["page"] == "PageResult", got["text"]
    assert got["verdict"] == "This backup is good"
    when = time.localtime(MADE)
    assert f"{when.tm_mday} November 2026, {when.tm_hour:02}:{when.tm_min:02}" in got["made"]
    assert f"{len(FILES)} files" in got["made"]
    text = "\n".join(got["lines"])
    assert "settings" in text and "with the key that opens them" in text and "home.tar.gz" in text
    assert got["key"] is False and got["field"] is False
    assert {p for p in bench.root.rglob("*")} == before


@windows
@real_age
def test_a_console_set_to_utf8_does_not_spoil_the_key(bench: Bench) -> None:
    path = bench.encrypt(archive(FILES))
    script = CHECK.replace("@FILE@", str(path)).replace(
        "$ui = New-ObWindow;", "$ui = New-ObWindow; $k = [Console]::In.ReadLine(); "
        "try { [Console]::InputEncoding = [Text.Encoding]::UTF8 } catch { }; ").replace(
        "= [Console]::In.ReadLine()\nInvoke", "= $k\nInvoke")
    assert bench.run(script + SAY)["page"] == "PageResult"


@windows
@real_age
def test_what_cannot_be_opened(bench: Bench) -> None:
    good = bench.encrypt(archive(FILES))
    raw = good.read_bytes()
    other, _ = new_pair()

    def check(data: bytes, secret: str | None = None) -> dict:
        (bench.root / "t.age").write_bytes(data)
        got = bench.run(CHECK.replace("@FILE@", str(bench.root / "t.age")) + SAY, secret)
        assert got["page"] == "PageChoose"
        return got["text"]

    assert "does not open this file" in check(raw, other)
    assert "not the key" in check(raw, "hunter2")
    assert "damaged" in check(raw[:-100])
    assert "damaged" in check(raw[:-30] + bytes([raw[-30] ^ 1]) + raw[-29:])
    assert "not an encrypted backup" in check(b"something else")
    for bad, words in ((b"no archive", "not an archive"), (archive(FILES)[:-200], "cannot be used"),
                       (archive({"config/../../evil": b"x"}), "would not put there"),
                       (archive({"evil": b"x"}), "would not put there"),
                       (archive({"/config/x": b"x"}), "would not put there"),
                       (archive({"config/link": b""}, tarfile.SYMTYPE), "not a file")):
        path = bench.encrypt(bad, "bad.age")
        assert words in check(path.read_bytes()), words


@windows
@real_age
def test_missing_parts_are_named(bench: Bench) -> None:
    files = {k: v for k, v in FILES.items() if k != "config/secrets.key"}
    files["also/home.tar.gz"] = files["also/home.tar.gz"][:-30]
    got = bench.run(CHECK.replace("@FILE@", str(bench.encrypt(archive(files)))) + SAY)
    text = "\n".join(got["lines"])
    assert "missing" in got["verdict"] and "but not the key" in text and "is damaged" in text


@windows
@real_age
def test_unpacking_into_a_folder_only_this_account_can_open(bench: Bench) -> None:
    plain = archive(FILES)
    script = CHECK.replace("@FILE@", str(bench.encrypt(plain))) + r"""
[void][IO.Directory]::CreateDirectory('@HERE@\out')
$env:OneDrive = '@HERE@\cloud'; [void][IO.Directory]::CreateDirectory('@HERE@\cloud\x')
Invoke-ObUnpack $ui '@HERE@\cloud\x'; $r = @($ui.ResultText.Text)
Invoke-ObUnpack $ui '@HERE@\out'; $r += $ui.Folder; $r += $ui.Renamed.Text
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$who = @(Get-ChildItem -LiteralPath $ui.Folder -Recurse -Force | ForEach-Object { $_.GetAccessControl('Access').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) } | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
$r += ($who.Count -eq 1 -and $who[0] -eq $me)
Invoke-ObUnpack $ui '@HERE@\out'; $r += $ui.Folder
Out-Json $r"""
    cloud, folder, renamed, private, second = bench.run(script)
    assert "OneDrive" in cloud and list((bench.root / "cloud" / "x").iterdir()) == []
    assert private is True and second == folder + " (2)"
    out = Path(folder)
    assert out.name.startswith("NetSentry backup 2026-11-")
    assert (out / "netsentry-backup.tar.gz").read_bytes() == plain
    odd = {"state/lan/AA:BB.json": "state/lan/AA_BB.json", "state/lan/same": "state/lan/same (2)"}
    for name, data in FILES.items():
        assert (out / odd.get(name, name)).read_bytes() == data, name
    assert renamed.startswith("2 files") and int((out / "config/config.yaml").stat().st_mtime) == MADE
    bench.no_key_on_disk()


@windows
@real_age
def test_unpacking_that_fails_is_taken_back(bench: Bench) -> None:
    got = bench.run(CHECK.replace("@FILE@", str(bench.encrypt(archive(FILES)))) + r"""
[void][IO.Directory]::CreateDirectory('@HERE@\out'); $script:n = 0
function Get-ObSafeName([string]$part) { $script:n++; if ($n -gt 6) { throw 'the disk is gone' }; return $part }
Invoke-ObUnpack $ui '@HERE@\out'
Out-Json @($ui.ResultText.Text, "$($ui.PageResult.Visibility)")""")
    assert "Not unpacked" in got[0] and "disk is gone" in got[0] and got[1] == "Visible"
    assert list((bench.root / "out").iterdir()) == []


@windows
def test_names_windows_does_not_allow(bench: Bench) -> None:
    got = bench.run(OPEN + r"""Out-Json @('a:b', 'con', 'NUL.txt', 'x. ', 'a\b', 'fine.json', 'console' | ForEach-Object { Get-ObSafeName $_ })""")
    assert got == ["a_b", "_con", "_NUL.txt", "x_", "a_b", "fine.json", "console"]


@windows
def test_fetching_the_newest_copy_of_this_pc(bench: Bench) -> None:
    """The command an administrator's PowerShell would get; here it runs without those rights."""
    source, to = bench.root / "it's here", bench.root / "to"
    source.mkdir()
    to.mkdir()
    for day in ("05", "07", "06"):
        (source / f"netsentry-2026-12-{day}T090000Z.age").write_text(day)
    bench.run(OPEN + rf"""
$code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((Get-ObFetchCommand '{str(source).replace("'", "''")}' '{to}')))
powershell.exe -NoProfile -NonInteractive -EncodedCommand $code | Out-Null
Out-Json @($LASTEXITCODE, 0)""")
    assert [(p.name, p.read_text()) for p in to.iterdir()] == [("netsentry-2026-12-07T090000Z.age", "07")]


# ─── the whole programs, clicked through ────────────────────────

# Runs a script as "Run with PowerShell" does. A timer plays the owner: one step each tick.
CLICKED = HEAD + r"""
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
$Seen = @{ Step = 0; Notes = @() }
function Click($b) { $b.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
$Owner = New-Object Windows.Threading.DispatcherTimer
$Owner.Interval = [TimeSpan]::FromMilliseconds(300)
$Owner.Add_Tick({
    $form = @([Windows.PresentationSource]::CurrentSources | ForEach-Object { $_.RootVisual } | Where-Object { $_ -is [Windows.Window] })[0]
    if (-not $form) { return }
    $w = $form.Tag
    if ($Seen.Step -ge $Steps.Count) { $form.Close(); return }
    $step = $Steps[$Seen.Step]; $Seen.Step++
    try { & $step } catch { $Seen.Notes += "$($_.Exception.Message)"; $form.Close() }
})
$Owner.Start()
"""


@windows
@real_age
def test_new_key_from_start_to_end(bench: Bench) -> None:
    got = bench.run(CLICKED + r"""
$Steps = @(
    { $Seen.Start = $w.Saved.IsEnabled; Click $w.Copy },
    { $Seen.Key = [Windows.Clipboard]::GetText(); Click $w.Saved },
    { $Seen.Cleared = -not [Windows.Clipboard]::ContainsText(); $w.Pasted.Password = $Seen.Key; Click $w.Check },
    { Click $w.CopyPublic }, { $Seen.Public = [Windows.Clipboard]::GetText(); Click $w.Done })
$said = (& '@TOOL@\new-key.ps1' 6>&1 | Out-String)
$b = @{ Key = $Seen.Key }; . '@TOOL@\age.ps1'
Out-Json @($Seen.Notes.Count, $Seen.Start, $Seen.Cleared, (Read-KyPublic '@KEYGEN@' $b), ($b.Public -ceq $Seen.Public), $said.Contains($Seen.Public), $said.Contains($Seen.Key))""")
    assert got == [0, False, True, True, True, True, False]
    bench.no_key_on_disk()


@windows
@real_age
def test_open_backup_from_start_to_end(bench: Bench) -> None:
    path = bench.encrypt(archive(FILES))
    got = bench.run(CLICKED + rf"""
$key = [Console]::In.ReadLine()
$Steps = @(
    {{ $w.Key.Password = $key; Click $w.Check }},
    {{ $Seen.Verdict = $w.Verdict.Text; $Seen.Page = "$($w.PageResult.Visibility)"; Click $w.Finish }})
$said = (& '@TOOL@\open-backup.ps1' '{path}' 6>&1 | Out-String)
Out-Json @($Seen.Notes.Count, $Seen.Verdict, $Seen.Page, $said.Trim())""")
    assert got == [0, "This backup is good", "Visible", ""]
    bench.no_key_on_disk()

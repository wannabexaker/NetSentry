# NetSentry PC agent
#
# This script is the ONLY thing the NetSentry key may run on this PC. The key is
# pinned to it in authorized_keys with
#   restrict,port-forwarding,permitopen="127.0.0.1:1234",from="<netsentry host>",
#   command="powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\NetSentry\pc-agent.ps1"
# so whatever the caller asks for arrives here as text in SSH_ORIGINAL_COMMAND and
# is only ever compared, whole, against the fixed list below. Nothing from it is
# executed, interpolated or passed on. To remove NetSentry's access: delete that
# key's line from authorized_keys (see README.md next to this file).
#
# Keep this file ASCII-only: Windows PowerShell 5.1 reads a script without a BOM
# in the system code page.

# ======================= installation-specific settings =======================
#
# $Core: a PowerShell module that starts and stops your AI services, so that this
#   agent, a tray app and a dashboard all agree on what runs. It must export
#     Start-Agent -Id <id>       -> $true when started
#     Stop-Agent -Id <id>        -> $true when stopped
#     Get-ServiceStatus -Id <id> -> object with .Name and .Running
#   and may export (each one is optional):
#     Get-ServiceRam -Id <id>    -> bytes      Get-AgentModel -Id <id> -> model name
#     Get-LoadedModels           -> names      Get-GameRunning         -> $true/$false
#     Stop-AllFree               -> frees GPU memory (stops what can be stopped)
#   Leave it pointing at a file that does not exist and the agent still works:
#   status reports the machine, start/stop/free-vram answer "not available".
#
# $Services: the service ids NetSentry may start and stop. They must match the
#   `services` list in NetSentry's workstation config, and each id must be lower
#   case letters, digits, "-" or "_".
#
# $NeedsLogin: services that only run inside a logged-on Windows session (they
#   start from a scheduled task "at log on", use the desktop, ...). Starting one
#   with nobody logged in is refused with a clear reason instead of failing.
#
# $BackupFolder: where the encrypted copies of NetSentry's backup are kept (an NTFS disk;
#   only administrators get in). $BackupMaxMB: the largest copy that is taken.
#   $BackupKeepFreeGB: no copy is taken when the disk would have less free than this.

$Core = 'C:\Path\To\YourLauncher\src\YourLauncher.Core.psm1'
$Services = @('lmstudio', 'hermes', 'openclaw')
$NeedsLogin = @('hermes', 'openclaw')
$BackupFolder = 'C:\ProgramData\NetSentry\backups'
$BackupMaxMB = 512
$BackupKeepFreeGB = 10

# ==============================================================================

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Log = Join-Path $PSScriptRoot 'agent.log'
$Allowed = @('status', 'summary', 'sleep', 'hibernate', 'shutdown', 'restart', 'cancel', 'free-vram',
             'anydesk status', 'anydesk off 30', 'anydesk off 120', 'anydesk on', 'backup list') +
           ($Services | ForEach-Object { "start $_"; "stop $_" })
$HaveCore = Test-Path -LiteralPath $Core -PathType Leaf

function Write-Log([string]$text) {
    try {
        if ((Test-Path $Log) -and (Get-Item $Log).Length -gt 512KB) { Move-Item $Log "$Log.1" -Force }
        Add-Content -Path $Log -Value ("{0:yyyy-MM-dd HH:mm:ss}  {1}" -f (Get-Date), $text) -Encoding UTF8
    } catch { }
}

function Out-Json($value) { $value | ConvertTo-Json -Depth 6 -Compress }

function Import-Core {
    if (-not $HaveCore) { return $false }
    Import-Module $Core -Force 3>$null
    return $true
}

function Test-Command([string]$name) { [bool](Get-Command $name -ErrorAction SilentlyContinue) }

function Test-LoggedOn {
    try { return [bool](@(quser 2>$null) | Select-Object -Skip 1 | Where-Object { $_ -match 'Active' }) } catch { return $false }
}

function Get-Gpu {
    # NVIDIA only (nvidia-smi ships with the driver). Anything else: null.
    try {
        $line = & nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw --format=csv,noheader,nounits 2>$null | Select-Object -First 1
        if (-not $line) { return $null }
        $f = $line -split '\s*,\s*'
        return [ordered]@{ name = $f[0]; temp_c = [int]$f[1]; load_pct = [int]$f[2]; vram_used_mb = [int]$f[3]; vram_total_mb = [int]$f[4]; power_w = [int][double]$f[5] }
    } catch { return $null }
}

function Get-Status {
    $os = Get-CimInstance Win32_OperatingSystem
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
    $status = [ordered]@{
        host = $env:COMPUTERNAME
        time = (Get-Date).ToString('s')
        uptime_s = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
        logged_on = Test-LoggedOn
        ram_used_mb = [int](($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1KB)
        ram_total_mb = [int]($os.TotalVisibleMemorySize / 1KB)
        disk_c_free_gb = [int]($disk.FreeSpace / 1GB)
        disk_c_total_gb = [int]($disk.Size / 1GB)
        gpu = Get-Gpu
        game_running = $null
        models_loaded = @()
        services = @()
    }
    if (-not $HaveCore) {
        $status.error = 'the service launcher module is not installed'
        return $status
    }
    try {
        Import-Core | Out-Null
        if (Test-Command 'Get-GameRunning') { try { $status.game_running = [bool](Get-GameRunning) } catch { } }
        if (Test-Command 'Get-LoadedModels') {
            try { $status.models_loaded = @(Get-LoadedModels | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_.Name) { [string]$_.Name } elseif ($_.identifier) { [string]$_.identifier } else { [string]$_ } }) } catch { }
        }
        $status.services = @(foreach ($id in $Services) {
            $s = Get-ServiceStatus -Id $id
            $ram = $null; if (Test-Command 'Get-ServiceRam') { try { $ram = [int]((Get-ServiceRam -Id $id) / 1MB) } catch { } }
            $model = $null; if (Test-Command 'Get-AgentModel') { try { $m = Get-AgentModel -Id $id; if ($m) { $model = [string]$m } } catch { } }
            [ordered]@{ id = $id; name = [string]$s.Name; running = [bool]$s.Running; ram_mb = $ram; model = $model }
        })
    } catch { $status.error = 'the service launcher module could not be read' }
    return $status
}

function Invoke-Service([string]$verb, [string]$id) {
    if (-not (Import-Core)) {
        return [ordered]@{ ok = $false; id = $id; running = $false; reported = $false; reason = 'not available on this PC' }
    }
    if ($verb -eq 'start') {
        if (($NeedsLogin -contains $id) -and -not (Test-LoggedOn)) {
            return [ordered]@{ ok = $false; id = $id; running = $false; reported = $false; reason = 'nobody is logged in on the PC' }
        }
        $ok = [bool](Start-Agent -Id $id)
    } else {
        $ok = [bool](Stop-Agent -Id $id)
    }
    $running = [bool](Get-ServiceStatus -Id $id).Running
    return [ordered]@{ ok = ($running -eq ($verb -eq 'start')); id = $id; running = $running; reported = $ok }
}

function Invoke-FreeVram {
    if (-not (Import-Core) -or -not (Test-Command 'Stop-AllFree')) {
        return [ordered]@{ ok = $false; reason = 'not available on this PC'; gpu = Get-Gpu }
    }
    Stop-AllFree | Out-Null
    return [ordered]@{ ok = $true; gpu = Get-Gpu }
}

# A page's share switch: 'share <page> on|off'. <page> is the page id from AI Mission
# Control's own list, lower-cased with every run of other characters turned into '-'
# (e.g. 'hermes/Dashboard' -> 'hermes-dashboard'). The caller's text is only compared
# against that list; the id handed on comes from the list, never from the caller.
function Get-PageSlug([string]$id) { return (($id.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')) }
function Find-SharePage([string]$slug) {
    Import-Module $Core -Force 3>$null
    foreach ($pd in @(Get-WebPages -SkipFirewall)) {
        if ((Get-PageSlug ([string]$pd.Id)) -ceq $slug) { return [string]$pd.Id }
    }
    return $null
}

# AI Mission Control actions (the /aicontrol screen). Every name the caller gives is only
# compared against a list AI Mission Control itself produces; what is handed on comes from
# that list. Each one runs through Invoke-TrackedAction (Source = netsentry), so the
# dashboard's "last action" and history show it, and answers with the summary after it.
#   mc svc <service> start|stop|restart     a service AI Mission Control shows
#   mc all start|stop                       start all / stop all and free the GPU
#   mc load <model key>  |  mc unload       load one LM Studio model / unload
#   mc use <service> <model key>            switch an agent to another model
#   mc game on|off                          game mode (free the GPU when a game starts)
#   mc open <service>                       start it (its page comes up with it) and share its pages
#   mc close <service>                      stop it and stop sharing its pages
#   mc models                               read-only: installed models + what each agent may use
#
# Anything that starts a process runs OUTSIDE this SSH session (WMI Win32_Process.Create):
# Windows ends every process of an SSH session when it closes, which took a page helper
# such as Hermes' dashboard down with it right after NetSentry had started it.
function Find-McService([string]$id) {
    foreach ($s in @(Get-ShownServices)) { if (([string]$s.Id) -ceq $id -and -not $s.Remote) { return [string]$s.Id } }
    return $null
}
function Get-McPageIds([string]$serviceId) {
    return @(Get-WebPages -SkipFirewall | Where-Object { ([string]$_.ServiceId) -ceq $serviceId } | ForEach-Object { [string]$_.Id })
}
# Runs one tracked action in a process of its own, outside this SSH session, and waits for
# its record to finish (ok / failed) or for the time limit. Target and value come from AI
# Mission Control's own lists, never from the caller.
function Invoke-McDetached([string]$kind, [string]$target, [string]$value, [int]$limitSec) {
    $q = { param($s) "'" + (([string]$s) -replace "'", "''") + "'" }
    $id = ([guid]::NewGuid().ToString('N')).Substring(0, 12)
    $cmd = "Import-Module $(& $q $Core) -Force 3>`$null; Invoke-TrackedAction -Kind $(& $q $kind) -Target $(& $q $target) -Value $(& $q $value) -Source 'netsentry' -ActionId '$id' | Out-Null"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
        CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $enc" }
    if ($r.ReturnValue -ne 0) { throw "could not start the action process ($($r.ReturnValue))" }
    $until = (Get-Date).AddSeconds($limitSec)
    while ((Get-Date) -lt $until) {
        Start-Sleep -Milliseconds 700
        $rec = @(Get-ActionHistory) | Where-Object { ([string]$_.Id) -eq $id } | Select-Object -First 1
        if ($rec -and ([string]$rec.State) -in 'ok', 'failed') { return }
    }
}

function Find-McModel([string]$key) {
    foreach ($m in @(Get-ModelCatalogCached)) { if (([string]$m.Key) -ceq $key) { return [string]$m.Key } }
    return $null
}

# ================================ backup copies ===============================
#
#   backup put <bytes> <sha256>   takes one encrypted copy of NetSentry's backup from
#                                 standard input (lines of Base64) and keeps it
#   backup list                   how many there are; time, size and hash of the newest
#
# This PC only keeps the copies: they are encrypted for a key that is not here. No word
# reads, renames or deletes one, and the caller chooses no name and no time. One copy a
# day is taken, and old ones are only tidied away here (Get-BkSurplus), so whoever takes
# over NetSentry's host cannot push the good copies out.

# An installed copy may still have a settings block from before these settings.
if (-not (Get-Variable -Name BackupFolder -ValueOnly -ErrorAction SilentlyContinue)) { $BackupFolder = 'C:\ProgramData\NetSentry\backups' }
if (-not (Get-Variable -Name BackupMaxMB -ValueOnly -ErrorAction SilentlyContinue)) { $BackupMaxMB = 512 }
if (-not (Get-Variable -Name BackupKeepFreeGB -ValueOnly -ErrorAction SilentlyContinue)) { $BackupKeepFreeGB = 10 }

$BkPutRe = [regex]'\Abackup put ([1-9][0-9]{0,11}) ([0-9a-f]{64})\z'
$BkNameRe = [regex]'\Anetsentry-([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6})Z\.age\z'
$BkHead = "age-encryption.org/v1`n"
$BkRights = @('S-1-5-18', 'S-1-5-32-544')    # SYSTEM and Administrators
$BkIdleSeconds = 60                          # without a single byte
$BkTotalSeconds = 1800
$BkKeepNewest = 8
$BkKeepDays = 30
$BkKeepMonths = 13                           # this month and the 12 before it

function Get-BkNow { return [DateTime]::UtcNow }
function Get-BkFree([string]$folder) { return (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($folder))).AvailableFreeSpace }

function Test-BkRights([string]$folder) {
    $acl = [IO.Directory]::GetAccessControl($folder, 'Access')
    $who = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
    return ($acl.AreAccessRulesProtected -and $who.Count -gt 0 -and -not @($who | Where-Object { $BkRights -notcontains $_ }).Count)
}

# The folder, for administrators only. Rights that were added to it are taken away again
# (Explorer adds some when you click "Continue"). False: it cannot be made safe.
function Initialize-BkFolder {
    try {
        $rights = New-Object Security.AccessControl.DirectorySecurity
        $rights.SetAccessRuleProtection($true, $false)
        foreach ($sid in $BkRights) {
            $rights.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
                (New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        }
        if (-not [IO.Directory]::Exists($BackupFolder)) { [void][IO.Directory]::CreateDirectory($BackupFolder, $rights) }
        if ([IO.File]::GetAttributes($BackupFolder) -band [IO.FileAttributes]::ReparsePoint) { return $false }
        if (-not (Test-BkRights $BackupFolder)) { [IO.Directory]::SetAccessControl($BackupFolder, $rights) }
        return (Test-BkRights $BackupFolder)
    } catch { return $false }
}

# The copies, oldest first. The time is the one in the name, which this script made.
function Get-BkCopies {
    if (-not [IO.Directory]::Exists($BackupFolder)) { return }
    $names = @([IO.Directory]::GetFiles($BackupFolder) | ForEach-Object { [IO.Path]::GetFileName($_) })
    [Array]::Sort($names, [StringComparer]::Ordinal)
    foreach ($name in $names) {
        $m = $BkNameRe.Match($name)
        $when = [DateTime]::MinValue
        if ($m.Success -and [DateTime]::TryParseExact($m.Groups[1].Value, "yyyy-MM-dd'T'HHmmss", [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$when)) { [pscustomobject]@{ Name = $name; Time = $when } }
    }
}

# Which copies may go. Kept: the newest 8, everything younger than 30 days, and the first
# copy of each of the last 13 months that have one. The first, because later ones of the
# same month cannot replace it; months that have one, because a wrong clock must not make
# every copy "old".
function Get-BkSurplus($copies, [DateTime]$now) {
    $copies = @($copies)
    $keep = @{}
    foreach ($c in @($copies | Select-Object -Last $BkKeepNewest)) { $keep[$c.Name] = $true }
    foreach ($m in @($copies | Group-Object { $_.Time.ToString('yyyyMM', [Globalization.CultureInfo]::InvariantCulture) } | Sort-Object Name | Select-Object -Last $BkKeepMonths)) { $keep[$m.Group[0].Name] = $true }
    return @($copies | Where-Object { -not $keep[$_.Name] -and ($now - $_.Time).TotalDays -gt $BkKeepDays })
}

# '' when a copy may be taken now, else why not.
function Get-BkRefusal([DateTime]$now) {
    $last = @(Get-BkCopies | Select-Object -Last 1)
    if (-not $last.Count -or $last[0].Time.Date -lt $now.Date) { return '' }
    if ($last[0].Time.Date -eq $now.Date) { return 'today' }
    return 'clock'                                           # the newest one is from the future
}

# Ends this script when nothing arrives any more. Waiting for a line cannot be interrupted
# from here, so a second thread watches. Windows then deletes the temporary file.
function Start-BkWatch($pulse) {
    $watch = [PowerShell]::Create()
    [void]$watch.AddScript({
        param($pulse, $idle, $total, $log)
        $begun = [DateTime]::UtcNow
        while (-not $pulse.Done) {
            Start-Sleep -Milliseconds 250
            $now = [DateTime]::UtcNow
            if (-not $pulse.Done -and (($now - $pulse.At).TotalSeconds -gt $idle -or ($now - $begun).TotalSeconds -gt $total)) {
                try { [IO.File]::AppendAllText($log, ('{0:yyyy-MM-dd HH:mm:ss}  backup put -> refused: too_slow' -f (Get-Date)) + "`r`n") } catch { }
                [Console]::Out.WriteLine('{"ok":false,"reason":"too_slow"}')
                [Console]::Out.Flush()
                [Environment]::Exit(0)
            }
        }
    }).AddArgument($pulse).AddArgument($BkIdleSeconds).AddArgument($BkTotalSeconds).AddArgument($Log)
    [void]$watch.BeginInvoke()
}

# Reads exactly $size bytes. '' or why not. They come as lines of Base64 through PowerShell's
# own input: powershell.exe reads standard input itself, also with -File, so a script that
# reads the raw stream beside it loses what has not arrived yet.
function Read-BkBytes($lines, [IO.Stream]$to, [long]$size, [string]$sha256) {
    $pulse = [hashtable]::Synchronized(@{ At = [DateTime]::UtcNow; Done = $false })
    Start-BkWatch $pulse
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $left = $size
        while ($left -gt 0) {
            if (-not $lines.MoveNext()) { return 'cut_off' }
            $pulse.At = [DateTime]::UtcNow
            $bytes = $null
            try { $bytes = [Convert]::FromBase64String([string]$lines.Current) } catch { }
            if ($null -eq $bytes -or $bytes.Length -eq 0 -or $bytes.Length -gt $left) { return 'hash' }
            $to.Write($bytes, 0, $bytes.Length)
            [void]$sha.TransformBlock($bytes, 0, $bytes.Length, $null, 0)
            $left -= $bytes.Length
        }
        [void]$sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
        if (([BitConverter]::ToString($sha.Hash) -replace '-', '').ToLowerInvariant() -cne $sha256) { return 'hash' }
    } finally { $pulse.Done = $true; $sha.Dispose() }
    $head = New-Object byte[] $BkHead.Length
    $to.Position = 0
    $n = $to.Read($head, 0, $head.Length)
    if ([Text.Encoding]::ASCII.GetString($head, 0, $n) -cne $BkHead) { return 'not_age' }
    $to.Flush($true)
    return ''
}

# '' when it is kept, else why not. The temporary file is deleted by Windows itself when
# this process ends, however it ends. A whole and checked one gets its real name as a
# second name (a hard link) first, which is what stays.
function Receive-BkCopy([long]$size, [string]$sha256, $lines) {
    if ($size -gt [long]$BackupMaxMB * 1MB) { return 'too_large' }
    if (-not (Initialize-BkFolder)) { return 'folder' }
    $why = Get-BkRefusal (Get-BkNow)
    if ($why) { return $why }
    if ((Get-BkFree $BackupFolder) - $size -lt [long]$BackupKeepFreeGB * 1GB) { return 'disk_full' }
    $tmp = Join-Path $BackupFolder 'incoming.tmp'
    try { $file = New-Object IO.FileStream($tmp, [IO.FileMode]::Create, [IO.FileAccess]::ReadWrite, [IO.FileShare]'Read, Delete', 65536, [IO.FileOptions]::DeleteOnClose) }
    catch {
        if ($_.Exception.GetBaseException().HResult -eq 0x80070020) { return 'busy' }        # another one is arriving
        return 'not_written'
    }
    try {
        $why = Read-BkBytes $lines $file $size $sha256
        if ($why) { return $why }
        $now = Get-BkNow
        $why = Get-BkRefusal $now                            # again: now nobody else can be first
        if ($why) { return $why }
        $name = 'netsentry-' + $now.ToString("yyyy-MM-dd'T'HHmmss'Z'", [Globalization.CultureInfo]::InvariantCulture) + '.age'
        New-Item -ItemType HardLink -Path (Join-Path $BackupFolder $name) -Value $tmp -ErrorAction Stop | Out-Null
    } catch {
        if ($_.Exception.GetBaseException().HResult -in 0x80070070, 0x80070027) { return 'disk_full' }
        Write-Log "backup: not written ($($_.Exception.GetBaseException().GetType().Name))"
        return 'not_written'
    } finally { try { $file.Dispose() } catch { } }
    foreach ($old in @(Get-BkSurplus (Get-BkCopies) $now)) {
        try { [IO.File]::Delete((Join-Path $BackupFolder $old.Name)); Write-Log "backup: tidied away $($old.Name)" } catch { }
    }
    return ''
}

function Get-BkList {
    $copies = @(Get-BkCopies)
    $newest = $null
    if ($copies.Count) {
        $file = [IO.File]::Open((Join-Path $BackupFolder $copies[-1].Name), 'Open', 'Read', 'Read')
        $sha = [Security.Cryptography.SHA256]::Create()
        try {                                                # from the disk, not from memory of it
            $hash = ([BitConverter]::ToString($sha.ComputeHash($file)) -replace '-', '').ToLowerInvariant()
            $newest = [ordered]@{ time = $copies[-1].Time.ToString("yyyy-MM-dd'T'HH':'mm':'ss'Z'", [Globalization.CultureInfo]::InvariantCulture); size = $file.Length; sha256 = $hash }
        } finally { $sha.Dispose(); $file.Dispose() }
    }
    return [ordered]@{ ok = $true; count = $copies.Count; newest = $newest }
}

function Invoke-Backup([string]$word, $lines) {
    if ($word -ceq 'backup list') { return (Get-BkList) }
    $m = $BkPutRe.Match($word)
    if (-not $m.Success) { throw 'not a backup action' }
    $size = [long]$m.Groups[1].Value; $sha256 = $m.Groups[2].Value
    $why = Receive-BkCopy $size $sha256 $lines
    Write-Log "backup put, $size bytes -> $(if ($why) { "refused: $why" } else { 'kept' })"
    if ($why) { return [ordered]@{ ok = $false; reason = $why } }
    return [ordered]@{ ok = $true; reason = $null; size = $size; sha256 = $sha256 }
}

# ================================== AnyDesk ===================================
#
#   anydesk status    read-only: is it on, is someone connected, the last sessions
#   anydesk off 30    off for 30 minutes ('off 120': two hours), then on by itself
#   anydesk on        on now
#
# AnyDesk.exe is never called and no AnyDesk file is ever written. Its files are
# untrusted input (ordinary users can write to its ProgramData folder): they are read
# up to a limit, parsed strictly, and no line of them is ever part of an answer or of
# agent.log. What does not fit is reported as null = not known, never as "nobody".
#
# Sessions are in ad.trace of the logged-on user (component 'back'). How a visitor was
# let in is in connection_trace.txt. Neither format is documented by AnyDesk. All times
# in them are UTC, and so is every time in the answers.

$AdService = 'AnyDesk'
$AdTask = 'NetSentry AnyDesk on'
$AdData = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AnyDesk'
$AdKeyFile = Join-Path $PSScriptRoot 'anydesk.key'
$AdStartExe = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$AdStartArgs = "start $AdService"
$AdTail = 2MB                 # of each trace, from its end
$AdConfMax = 1MB
$AdLineMax = 2000             # characters; a longer line is not one of AnyDesk's
$AdEventsMax = 600            # the newest ones; a flooded log must not keep the agent busy
$AdRecent = 20
$AdPortable = $false          # tools/anydesk-reporter, on a PC without the service, sets it
$AdPairSeconds = 120          # a request and the session it became
$AdInv = [Globalization.CultureInfo]::InvariantCulture
$AdUtc = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
$AdTraceRe = [regex]'^\s{0,12}[a-z]{3,10}\s{1,12}(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\s{1,24}([a-z]{2,10})\s{1,12}(\d{1,10})\s{1,12}(\d{1,10})\s{1,60}(?:\d{1,10}\s{1,60})?([A-Za-z][A-Za-z0-9_.:-]{0,60}) - (.*)$'
$AdRequestRe = [regex]'^Incoming session request:(.*)\((\d{6,12})\)\s*$'
$AdOutgoingRe = [regex]'^Received outgoing connection request for address (\d{6,12})\.?\s*$'
$AdConnectionRe = [regex]'^\s{0,12}(Incoming|Outgoing)\s{1,40}(\d{4}-\d\d-\d\d), (\d\d:\d\d)\s{1,40}([A-Za-z]{2,20})\s{1,40}(\d{6,12})(?:\s|$)'

function Format-AdTime($when) {
    if ($null -eq $when) { return $null }
    return ([DateTime]$when).ToString("yyyy-MM-dd'T'HH':'mm':'ss'Z'", $AdInv)
}

# The file or folder <root>\<a>\<b>..., or null when a part is missing or is a link.
function Get-AdPlainItem([string]$root, [string[]]$parts) {
    $at = $root
    $item = Get-Item -LiteralPath $at -Force -ErrorAction SilentlyContinue
    foreach ($part in @('') + $parts) {
        if ($part) {
            $at = Join-Path $at $part
            $item = Get-Item -LiteralPath $at -Force -ErrorAction SilentlyContinue
        }
        if (-not $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $null }
    }
    return $item
}

# The last $max bytes of a file AnyDesk may be writing to. Throws when it cannot be read.
function Read-AdText([string]$path, [int]$max) {
    $f = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        $from = [Math]::Max([long]0, $f.Length - $max)
        $from += $from % 2                                   # keep UTF-16 characters whole
        [void]$f.Seek($from, [IO.SeekOrigin]::Begin)
        $bytes = New-Object byte[] $max
        $n = 0
        while ($n -lt $max) {
            $got = $f.Read($bytes, $n, $max - $n)
            if ($got -le 0) { break }
            $n += $got
        }
    } finally { $f.Dispose() }
    # AnyDesk writes UTF-16 without a byte-order mark: every other byte is 0 then.
    $zeros = 0; $looked = [Math]::Min($n, 400)
    for ($i = 1; $i -lt $looked; $i += 2) { if ($bytes[$i] -eq 0) { $zeros++ } }
    $wide = ($looked -ge 2) -and ($zeros * 4 -gt $looked)
    $text = if ($wide) { [Text.Encoding]::Unicode.GetString($bytes, 0, $n - ($n % 2)) } else { [Text.Encoding]::UTF8.GetString($bytes, 0, $n) }
    if ($from -gt 0) {                                       # the first line is cut
        $nl = $text.IndexOf("`n")
        $text = if ($nl -ge 0) { $text.Substring($nl + 1) } else { '' }
    }
    return $text.TrimStart([char]0xFEFF)
}

# A visitor chooses this text: letters, digits and a few signs stay, 40 characters at most.
function Get-AdAlias([string]$text) {
    $clean = ([regex]::Replace($text, '[^\p{L}\p{N} ._@-]+', ' ') -replace ' {2,}', ' ').Trim()
    return $clean.Substring(0, [Math]::Min(40, $clean.Length)).Trim()
}

# ad.trace -> @{ Familiar; Events }. Only messages that were seen in real traces count.
function ConvertFrom-AdTrace([string]$text) {
    $events = New-Object Collections.Generic.List[object]
    $lines = $text.Split("`n")
    $seen = 0; $fit = 0
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        $sample = ($i -ge $lines.Length - 300)
        if (-not $sample -and $line.IndexOf('ession') -lt 0 -and $line.IndexOf('connection request') -lt 0) { continue }
        $line = $line.TrimEnd()
        if (-not $line) { continue }
        if ($sample) { $seen++ }
        if ($line.Length -gt $AdLineMax) { continue }
        $m = $AdTraceRe.Match($line)
        if (-not $m.Success) { continue }
        $when = [DateTime]::MinValue
        if (-not [DateTime]::TryParseExact($m.Groups[1].Value, 'yyyy-MM-dd HH:mm:ss.fff', $AdInv, $AdUtc, [ref]$when)) { continue }
        if ($sample) { $fit++ }
        $component = $m.Groups[2].Value; $module = $m.Groups[5].Value; $msg = $m.Groups[6].Value
        $dir = $null; $kind = $null; $peer = $null; $alias = ''
        if ($component -ceq 'back' -and $module -ceq 'app.backend_session') {
            $dir = 'in'
            if ($msg.StartsWith('Incoming session request:', [StringComparison]::Ordinal)) {
                $kind = 'request'                            # unreadable: a request of an unknown peer
                $r = $AdRequestRe.Match($msg)
                if ($r.Success) { $peer = $r.Groups[2].Value; $alias = Get-AdAlias $r.Groups[1].Value }
            }
            elseif ($msg -ceq 'Session started (ok).') { $kind = 'start' }
            elseif ($msg -ceq 'Session stopped.') { $kind = 'stop' }
        } elseif ($component -ceq 'front' -and $module -ceq 'app.frontend_session') {
            $dir = 'out'
            if ($msg -ceq 'Session started.') { $kind = 'start' }
            elseif ($msg -ceq 'Session stopped.') { $kind = 'stop' }
        } elseif ($module -ceq 'app.service' -and $msg.StartsWith('Received outgoing connection request', [StringComparison]::Ordinal)) {
            $dir = 'out'; $kind = 'request'
            $r = $AdOutgoingRe.Match($msg)
            if ($r.Success) { $peer = $r.Groups[1].Value }
        }
        if ($kind) {
            # Lines within one second are not always in order, so whole seconds count.
            $second = $when.AddTicks(-($when.Ticks % [TimeSpan]::TicksPerSecond))
            $events.Add([pscustomobject]@{ Index = $i; Dir = $dir; Kind = $kind; Time = $when; Second = $second
                                           ProcessId = [long]$m.Groups[3].Value; Peer = $peer; Alias = $alias })
        }
    }
    return @{ Familiar = ($seen -gt 0 -and $fit * 2 -ge $seen); Empty = ($seen -eq 0)
              Events = @($events.ToArray() | Select-Object -Last $AdEventsMax) }
}

# Who a session belongs to: the request of the same process, else the only request
# shortly before it (an accepted visitor gets a second process). Two candidates: null.
function Find-AdRequest($start, $events) {
    $requests = @($events | Where-Object { $_.Kind -eq 'request' -and $_.Dir -eq $start.Dir -and $_.Second -le $start.Second })
    $own = @($requests | Where-Object { $_.ProcessId -eq $start.ProcessId } | Sort-Object Second, Index)
    if ($own.Count) { return $own[-1] }
    $used = @($events | Where-Object { $_.Kind -eq 'start' } | ForEach-Object { $_.ProcessId })
    $near = @($requests | Where-Object { ($start.Second - $_.Second).TotalSeconds -le $AdPairSeconds -and
                                         ($_.Dir -eq 'out' -or $used -notcontains $_.ProcessId) } | Sort-Object Second, Index)
    if ($near.Count -and @($near | ForEach-Object { [string]$_.Peer } | Select-Object -Unique).Count -eq 1) { return $near[-1] }
    return $null
}

# The sessions of one trace file. An end only counts after a start of the same process.
function Get-AdSessions($events) {
    $out = New-Object Collections.Generic.List[object]
    foreach ($group in @($events | Where-Object { $_.Kind -ne 'request' } | Group-Object Dir, ProcessId)) {
        $open = $null
        foreach ($e in @($group.Group | Sort-Object Second, Kind, Index)) {      # 'start' sorts before 'stop'
            if ($e.Kind -eq 'start') {
                if ($open) { $open.Open = $false }           # no end seen: ended, time not known
                $r = Find-AdRequest $e $events
                $peer = $null; $alias = ''
                if ($r) { $peer = $r.Peer; $alias = $r.Alias }
                $open = [pscustomobject]@{ Dir = $e.Dir; Peer = $peer; Alias = $alias; Start = $e.Time; Second = $e.Second
                                           End = $null; Open = $true; ProcessId = $e.ProcessId; Auth = $null }
                $out.Add($open)
            } elseif ($open) {
                $open.End = $e.Second; $open.Open = $false; $open = $null
            }
        }
    }
    return $out.ToArray()
}

# connection_trace.txt -> rows: direction, minute, peer, how (null = a word not seen before).
function ConvertFrom-AdConnections([string]$text) {
    $how = @{ 'User' = 'user'; 'Passwd' = 'password'; 'Token' = 'token' }
    foreach ($line in @($text.Split("`n") | Select-Object -Last $AdEventsMax)) {
        if ($line.Length -gt $AdLineMax) { continue }
        $m = $AdConnectionRe.Match($line.TrimEnd())
        if (-not $m.Success -or $m.Groups[4].Value -eq 'REJECTED') { continue }
        $when = [DateTime]::MinValue
        if (-not [DateTime]::TryParseExact("$($m.Groups[2].Value) $($m.Groups[3].Value)", 'yyyy-MM-dd HH:mm', $AdInv, $AdUtc, [ref]$when)) { continue }
        [pscustomobject]@{ Dir = $(if ($m.Groups[1].Value -eq 'Incoming') { 'in' } else { 'out' }); Minute = $when
                           Auth = $how[$m.Groups[4].Value]; Peer = $m.Groups[5].Value }
    }
}

function Set-AdAuth($sessions, $rows) {
    foreach ($s in @($sessions)) {
        if (-not $s.Peer) { continue }
        $near = @($rows | Where-Object { $_.Dir -eq $s.Dir -and $_.Peer -ceq $s.Peer -and
                                         ($s.Second - $_.Minute).TotalSeconds -ge -60 -and ($s.Second - $_.Minute).TotalSeconds -lt 120 })
        $kinds = @($near | ForEach-Object { [string]$_.Auth } | Select-Object -Unique)
        if ($kinds.Count -eq 1 -and $kinds[0]) { $s.Auth = $kinds[0] }
    }
}

# What one AnyDesk process is: 'backend' (a visitor, or a request), 'quiet' (service, tray,
# the plain window) or 'other' (not seen before, or its command line cannot be read).
function Get-AdRole([string]$commandLine) {
    $rest = $commandLine.Trim()
    if (-not $rest) { return 'other' }
    if ($rest -match '(^|\s)--backend(\s|=|$)') { return 'backend' }
    $rest = ($rest -replace '^("[^"]*"|.*?\.exe(?=\s|$)|\S+)', '').Trim()
    if ($rest -eq '' -or $rest -match '^--(service|control)$') { return 'quiet' }
    if ($AdPortable -and $rest -match '^--local-(service|control)$') { return 'quiet' }
    return 'other'
}

# Throws when the list cannot be read.
function Get-AdProcesses {
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='AnyDesk.exe'" -ErrorAction Stop)) {
        if (-not $p) { continue }
        $started = $null
        if ($p.CreationDate) { $started = ([DateTime]$p.CreationDate).ToUniversalTime() }
        [pscustomobject]@{ Id = [long]$p.ProcessId; Started = $started; Role = (Get-AdRole ([string]$p.CommandLine)); Path = [string]$p.ExecutablePath }
    }
}

# A session is active when it has no end AND its process is alive, is AnyDesk and started
# before that line. A live backend that no such session explains is 'Unexplained'.
function Resolve-AdActive($sessions, $processes) {
    $active = New-Object Collections.Generic.List[object]
    $explained = @()
    foreach ($s in @($sessions | Where-Object { $_.Open })) {
        $p = @($processes | Where-Object { $_.Id -eq $s.ProcessId -and $_.Started -and $_.Started -le $s.Start })
        if ($p.Count) { $active.Add($s); $explained += $s.ProcessId } else { $s.Open = $false }
    }
    $rest = @($processes | Where-Object { $_.Role -ne 'quiet' -and $explained -notcontains $_.Id })
    $why = $null
    if (@($rest | Where-Object { $_.Role -eq 'backend' }).Count) { $why = 'backend' } elseif ($rest.Count) { $why = 'other' }
    return @{ Active = $active.ToArray(); Unexplained = $why }
}

# The profile folders of the accounts on this PC (Windows' own list, not AnyDesk's).
function Get-AdProfileRoots {
    foreach ($key in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
        if ($key.PSChildName -notmatch '^S-1-(5-21|12-1)-[0-9-]+$') { continue }
        $path = [string]$key.GetValue('ProfileImagePath')
        if ($path -match '^[A-Za-z]:\\') { $path }
    }
}

# Every profile's ad.trace, newest change first.
function Get-AdTraceFiles {
    $files = foreach ($root in @(Get-AdProfileRoots)) {
        $file = Get-AdPlainItem $root @('AppData', 'Roaming', 'AnyDesk', 'ad.trace')
        if ($file -and -not $file.PSIsContainer) { $file }
    }
    return @($files | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 8)
}

# @{ State = ok|missing|unreadable|unfamiliar; Sessions }. The newest file decides the state.
function Read-AdTraces($files) {
    $state = 'missing'; $sessions = @(); $first = $true
    foreach ($file in @($files)) {
        if (-not $file) { continue }
        $one = 'ok'
        try {
            $trace = ConvertFrom-AdTrace (Read-AdText $file.FullName $AdTail)
            if ($trace.Empty) { $one = 'missing' }
            elseif (-not $trace.Familiar) { $one = 'unfamiliar' }
            else { $sessions += @(Get-AdSessions $trace.Events) }
        } catch { $one = 'unreadable' }
        if ($first) { $state = $one; $first = $false }
    }
    return @{ State = $state; Sessions = $sessions }
}

# The few settings that decide who gets in; AnyDesk rewrites its files all the time, so
# nothing else in them counts. Returns sorted 'file|key=value' lines, null = not readable.
function Read-AdSettingLines([string]$folder) {
    $lines = @(); $found = $false
    foreach ($name in 'system.conf', 'service.conf') {
        $file = Get-AdPlainItem $folder @($name)
        if (-not $file -or $file.PSIsContainer) { continue }
        if ($file.Length -gt $AdConfMax -or $file.Length -eq 0) { return $null }
        $found = $true
        foreach ($line in (Read-AdText $file.FullName $AdConfMax).Split("`n")) {
            $at = $line.IndexOf('=')
            if ($at -le 0 -or $at -gt 200) { continue }
            $key = $line.Substring(0, $at).Trim()
            if ($key -cmatch '^ad\.security\.(acl_enabled|acl_list|interactive_access)$' -or
                $key -cmatch '^ad\.(anynet\.direct|features\.unattended|features\.two_factor_auth)$' -or
                $key -cmatch '^ad\.anynet\.pwd_(hash|salt)$' -or
                $key -cmatch '^ad\.[A-Za-z0-9_.-]*\.(pwd|salt)$' -or
                $key -cmatch '^ad\.security\.permission_profiles\.[A-Za-z0-9_-]+\.(enabled|permissions\.[A-Za-z0-9_.-]+)$') {
                $lines += "$name|$key=" + $line.Substring($at + 1).Trim()
            }
        }
    }
    if (-not $found) { return $null }
    [Array]::Sort($lines, [StringComparer]::Ordinal)
    return ,[string[]]$lines
}

# The key of the fingerprint: 32 random bytes that never leave this admin-only folder.
function Get-AdKey {
    if (-not (Test-Path -LiteralPath $AdKeyFile)) {
        $key = New-Object byte[] 32
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($key) } finally { $rng.Dispose() }
        $tmp = "$AdKeyFile.$PID.tmp"
        [IO.File]::WriteAllBytes($tmp, $key)
        try { [IO.File]::Move($tmp, $AdKeyFile) } catch { [IO.File]::Delete($tmp) }      # another call was first
    }
    $key = [IO.File]::ReadAllBytes($AdKeyFile)
    if ($key.Length -ne 32) { throw 'the key file is damaged' }
    return ,$key
}

function Get-AdFingerprint([string[]]$lines) {
    try {
        $hmac = New-Object Security.Cryptography.HMACSHA256 (,(Get-AdKey))
        try { $hash = $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))) } finally { $hmac.Dispose() }
        return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } catch {
        Write-Log "anydesk: no fingerprint ($($_.Exception.GetType().Name))"
        return $null
    }
}

# Harmless facts plus one fingerprint. A missing key means AnyDesk's default, not "off".
function Get-AdSettings([string]$folder) {
    $lines = $null
    for ($try = 0; $try -lt 3; $try++) {                     # not while AnyDesk is writing them
        try { $lines = Read-AdSettingLines $folder } catch { $lines = $null }
        Start-Sleep -Milliseconds 150
        try { $again = Read-AdSettingLines $folder } catch { $again = $null }
        if ($null -ne $lines -and $null -ne $again -and ($lines -join "`n") -ceq ($again -join "`n")) { break }
        $lines = $null
    }
    if ($null -eq $lines) { return $null }
    $value = @{}; $profiles = @()
    foreach ($line in $lines) {
        $key, $v = $line.Substring($line.IndexOf('|') + 1).Split([char[]]'=', 2)
        $value[$key] = $v
        if ($v -and $key -cmatch '\.([A-Za-z0-9_-]{1,40})\.pwd$') { $profiles += $Matches[1] }
        elseif ($v -and $key -ceq 'ad.anynet.pwd_hash') { $profiles += '_unattended_access' }
    }
    $flag = { param($v) if ($v -in 'true', '1') { $true } elseif ($v -in 'false', '0') { $false } else { $null } }
    $acl = & $flag $value['ad.security.acl_enabled']
    $count = @(([string]$value['ad.security.acl_list']).Split([char[]]';,') | Where-Object { $_.Trim() }).Count
    $interactive = 'default'
    if ($value.ContainsKey('ad.security.interactive_access')) {
        $interactive = @{ '0' = 'always'; '1' = 'window'; '2' = 'never' }[$value['ad.security.interactive_access']]
    }
    $direct = 'default'
    if ($value.ContainsKey('ad.anynet.direct')) {
        $on = & $flag $value['ad.anynet.direct']
        $direct = $(if ($null -eq $on) { $null } elseif ($on) { 'on' } else { 'off' })
    }
    return [ordered]@{
        acl = $acl; acl_count = $count; interactive = $interactive; direct = $direct
        password_profiles = @($profiles | Sort-Object -Unique | Select-Object -First 10)
        fingerprint = (Get-AdFingerprint $lines)
    }
}

# Version and signature of the program the service runs.
function Get-AdProgram([string]$commandLine) {
    $r = @{ Version = $null; SignerOk = $null }
    if ($commandLine -notmatch '^\s*(?:"([^"]+\.exe)"|(.+?\.exe)(?:\s|$))') { return $r }
    $exe = "$($Matches[1])$($Matches[2])"
    try {
        $info = (Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo
        foreach ($v in $info.FileVersion, $info.ProductVersion) {      # '9.8.1' and '9.8'
            if (-not $r.Version -and "$v" -match '\d{1,4}(\.\d{1,5}){1,3}') { $r.Version = $Matches[0] }
        }
    } catch { }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
        $r.SignerOk = [bool]("$($sig.Status)" -eq 'Valid' -and $sig.SignerCertificate.Subject -cmatch '(^|, )O="?AnyDesk Software GmbH"?(,|$)')
    } catch { }
    return $r
}

# The same for a portable AnyDesk, from the programs that run now. One that is not signed by
# AnyDesk is enough for "no". Closed, or not readable: not known.
function Get-AdRunningProgram($processes) {
    $r = @{ Version = $null; SignerOk = $null }
    foreach ($path in @($processes | ForEach-Object { $_.Path } | Where-Object { $_ } | Select-Object -Unique -First 4)) {
        $one = Get-AdProgram "`"$path`""
        if (-not $r.Version) { $r.Version = $one.Version }
        if ($null -eq $r.SignerOk -or $one.SignerOk -eq $false) { $r.SignerOk = $one.SignerOk }
    }
    return $r
}

# Does it hold a link to AnyDesk's network? Says nothing about sessions.
function Test-AdOnline($processes) {
    $ids = @($processes | ForEach-Object { $_.Id })
    if (-not $ids.Count) { return $false }
    try {
        $links = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object {
            $ids -contains $_.OwningProcess -and $_.RemotePort -in 80, 443, 6568 -and $_.RemoteAddress -notmatch '^(127\.|::1$)' })
        return [bool]$links.Count
    } catch { return $null }
}

# When the task brings AnyDesk back (UTC), or null when it is missing or not exactly ours.
function Get-AdReturn {
    try {
        $task = @(Get-ScheduledTask -TaskName $AdTask -TaskPath '\' -ErrorAction Stop)
        if ($task.Count -ne 1) { return $null }
        $task = $task[0]
        $actions = @($task.Actions); $triggers = @($task.Triggers)
        if ($actions.Count -ne 1 -or $triggers.Count -ne 1) { return $null }
        if ($actions[0].Execute -ine $AdStartExe -or $actions[0].Arguments -cne $AdStartArgs) { return $null }
        if ("$($task.State)" -eq 'Disabled' -or -not $task.Settings.Enabled -or -not $triggers[0].Enabled) { return $null }
        if (-not $task.Settings.StartWhenAvailable -or $task.Settings.DisallowStartIfOnBatteries -or $task.Settings.StopIfGoingOnBatteries) { return $null }
        $user = [string]$task.Principal.UserId
        if ($user -notin 'SYSTEM', 'S-1-5-18') {             # the name differs per Windows language
            $sid = (New-Object Security.Principal.NTAccount $user).Translate([Security.Principal.SecurityIdentifier]).Value
            if ($sid -ne 'S-1-5-18') { return $null }
        }
        return [DateTimeOffset]::Parse([string]$triggers[0].StartBoundary, $AdInv, [Globalization.DateTimeStyles]::AssumeLocal).UtcDateTime
    } catch { return $null }
}

# Registers (or replaces in one step) the one-time task, reads it back and checks it.
function Set-AdReturn([int]$minutes) {
    $at = [DateTime]::UtcNow.AddMinutes($minutes)
    try {
        $action = New-ScheduledTaskAction -Execute $AdStartExe -Argument $AdStartArgs
        $trigger = New-ScheduledTaskTrigger -Once -At $at.ToLocalTime()
        $trigger.StartBoundary = Format-AdTime $at           # in UTC: a clock change does not move it
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $AdTask -TaskPath '\' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force -ErrorAction Stop | Out-Null
    } catch {
        Write-Log "anydesk: the task was not registered ($($_.Exception.GetType().Name))"
        return $null
    }
    $back = Get-AdReturn
    if ($null -eq $back -or [Math]::Abs(($back - $at).TotalSeconds) -gt 5) { return $null }
    return $back
}

function Remove-AdReturn {
    try { Unregister-ScheduledTask -TaskName $AdTask -TaskPath '\' -Confirm:$false -ErrorAction Stop | Out-Null } catch { }
}

function Get-AdServiceState {
    $s = Get-Service -Name $AdService -ErrorAction SilentlyContinue
    if ($s) { return [string]$s.Status }
    return ''
}

function Wait-AdService([string]$state, [int]$times) {
    for ($i = 0; $i -lt $times; $i++) {
        if ((Get-AdServiceState) -eq $state) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return ((Get-AdServiceState) -eq $state)
}

function Start-AdService {
    for ($i = 0; $i -lt 6; $i++) {                           # it may still be busy stopping
        if ((Get-AdServiceState) -ne 'Running') {
            try { Start-Service -Name $AdService -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null } catch { }
        }
        if (Wait-AdService 'Running' 4) { return $true }
    }
    return $false
}

function New-AdResult([bool]$ok, $reason) {
    $off = $null; $running = ((Get-AdServiceState) -eq 'Running')
    if (-not $running) { $off = Format-AdTime (Get-AdReturn) }
    $left = $null; $session = $null
    try {
        $p = @(Get-AdProcesses)
        $left = $p.Count; $session = [bool]@($p | Where-Object { $_.Role -ne 'quiet' }).Count
    } catch { }
    return [ordered]@{ ok = $ok; reason = $reason; running = $running; off_until = $off; left = $left; session_left = $session }
}

# The way back is set up and checked before anything is stopped. The start type of the
# service is not touched, so a restart of the PC brings AnyDesk back too.
function Invoke-AdOff([int]$minutes) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$AdService'" -ErrorAction Stop
    if (-not $svc) { return (New-AdResult $false 'no_service') }
    if ($svc.StartMode -eq 'Disabled') { return (New-AdResult $false 'disabled') }
    if ($null -eq (Set-AdReturn $minutes)) {
        if ((Get-AdServiceState) -eq 'Running') {
            Remove-AdReturn                                  # nothing was stopped
        } else {
            # Off already, from before. If that way back is gone too, switch it on now.
            $old = Get-AdReturn
            if ($null -eq $old -or $old -lt [DateTime]::UtcNow) { [void](Start-AdService) }
        }
        return (New-AdResult $false 'no_task')
    }
    try { Stop-Service -Name $AdService -Force -NoWait -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null } catch { }
    if (-not (Wait-AdService 'Stopped' 30)) {
        if (Start-AdService) { Remove-AdReturn }             # else the task stays as the way back
        return (New-AdResult $false 'not_stopped')
    }
    for ($i = 0; $i -lt 10; $i++) {                          # its other processes get 5 s to end
        try { if (-not @(Get-AdProcesses).Count) { break } } catch { break }
        Start-Sleep -Milliseconds 500
    }
    return (New-AdResult $true $null)
}

function Invoke-AdOn {
    if (-not (Get-AdServiceState)) { return (New-AdResult $false 'no_service') }
    if (-not (Start-AdService)) { return (New-AdResult $false 'not_started') }
    Remove-AdReturn
    return (New-AdResult $true $null)
}

function Get-AdStatus {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$AdService'" -ErrorAction Stop
    $files = @(Get-AdTraceFiles)
    # The log first, then the processes: a session that starts in between is then a live
    # backend without a start (not known), never "nobody".
    $traces = Read-AdTraces $files
    $processes = $null
    try { $processes = @(Get-AdProcesses) } catch { }
    $folder = $null
    if ($svc) { $folder = $AdData } elseif ($files.Count) { $folder = $files[0].DirectoryName }

    $install = 'none'
    if ($svc) { $install = 'service' } elseif (($null -ne $processes -and $processes.Count) -or $files.Count) { $install = 'portable' }
    $running = $null
    if ($svc) {
        if ($svc.State -eq 'Running') { $running = $true } elseif ($svc.State -eq 'Stopped') { $running = $false }
    } elseif ($null -ne $processes) { $running = [bool]$processes.Count }

    $rows = @()
    if ($folder) {
        try {
            $file = Get-AdPlainItem $folder @('connection_trace.txt')
            if ($file -and -not $file.PSIsContainer) { $rows = @(ConvertFrom-AdConnections (Read-AdText $file.FullName $AdTail)) }
        } catch { $rows = @() }
    }
    $sessions = @($traces.Sessions | Sort-Object Second -Descending | Select-Object -First 200)

    $active = $null; $unexplained = $null
    if ($null -ne $processes) {
        $now = Resolve-AdActive $sessions $processes
        $unexplained = $now.Unexplained
        # "Nobody" needs a log that can be read and no process that could be a visitor.
        if ($now.Active.Count -or -not $processes.Count -or ($traces.State -eq 'ok' -and -not $unexplained)) { $active = @($now.Active) }
    }
    $recent = @()
    if ($null -ne $processes) { $recent = @($sessions | Where-Object { -not $_.Open } | Select-Object -First $AdRecent) }
    Set-AdAuth (@($active | Where-Object { $_ }) + $recent) $rows

    if ($AdPortable -and -not $svc) { $program = Get-AdRunningProgram $processes }
    else { $program = Get-AdProgram ([string]$(if ($svc) { $svc.PathName })) }
    $status = [ordered]@{
        schema = 'netsentry.anydesk/1'; time = (Format-AdTime ([DateTime]::UtcNow))
        install = $install; version = $program.Version; signer_ok = $program.SignerOk
        running = $running; online = $null; off_until = $null
        processes = $null; trace = $traces.State; unexplained = $unexplained
        active = $null; recent = @(); settings = $null
    }
    if ($null -ne $processes) { $status.processes = $processes.Count; $status.online = Test-AdOnline $processes }
    if ($svc -and $running -eq $false) { $status.off_until = Format-AdTime (Get-AdReturn) }
    if ($null -ne $active) {
        $status.active = @($active | Select-Object -First 10 | ForEach-Object {
            [ordered]@{ dir = $_.Dir; peer = $_.Peer; alias = $_.Alias; since = (Format-AdTime $_.Second); auth = $_.Auth } })
    }
    $status.recent = @($recent | ForEach-Object {
        [ordered]@{ dir = $_.Dir; peer = $_.Peer; alias = $_.Alias; start = (Format-AdTime $_.Second); end = (Format-AdTime $_.End); auth = $_.Auth } })
    if ($folder) { $status.settings = Get-AdSettings $folder }
    return $status
}

function Invoke-AnyDesk([string]$word) {
    if ($word -ceq 'anydesk status') { return (Get-AdStatus) }
    $r = $null
    if ($word -ceq 'anydesk off 30') { $r = Invoke-AdOff 30 }
    elseif ($word -ceq 'anydesk off 120') { $r = Invoke-AdOff 120 }
    elseif ($word -ceq 'anydesk on') { $r = Invoke-AdOn }
    if ($null -eq $r) { throw 'not an AnyDesk action' }
    Write-Log "$word -> ok=$($r.ok) $($r.reason) running=$($r.running) left=$($r.left)"
    return $r
}

# The tests and tools/anydesk-reporter load the functions above without running anything.
# A caller cannot set a PowerShell variable: only SSH_ORIGINAL_COMMAND reaches this script.
if ((Get-Variable -Name NetSentryLoadOnly -ValueOnly -ErrorAction SilentlyContinue) -eq $true) { return }
$action = ("$env:SSH_ORIGINAL_COMMAND").Trim()
$StdIn = $input                          # only "backup put" reads it
$SharePage = $null
$Mc = $null
if ($action -cmatch '^share ([a-z0-9-]{1,40}) (on|off)$') {
    try { $SharePage = Find-SharePage $Matches[1] } catch { $SharePage = $null }
    if ($SharePage) { $Allowed += $action }
} elseif ($BkPutRe.IsMatch($action)) {
    $Allowed += $action
} elseif ($action -cmatch '^mc ') {
    try {
        Import-Module $Core -Force 3>$null
        if ($action -cmatch '^mc svc ([a-z0-9_-]{1,32}) (start|stop|restart)$') {
            $id = Find-McService $Matches[1]
            if ($id) { $Mc = @{ Kind = (Get-Culture).TextInfo.ToTitleCase($Matches[2]); Target = $id; Value = '' } }
        } elseif ($action -cmatch '^mc all (start|stop)$') {
            $Mc = @{ Kind = $(if ($Matches[1] -eq 'start') { 'StartAll' } else { 'StopAll' }); Target = ''; Value = '' }
        } elseif ($action -cmatch '^mc load ((?!\S*\.\.)[A-Za-z0-9._@][A-Za-z0-9._/@-]{0,119})$') {
            $key = Find-McModel $Matches[1]
            if ($key) { $Mc = @{ Kind = 'Load'; Target = $key; Value = '' } }
        } elseif ($action -ceq 'mc unload') {
            $Mc = @{ Kind = 'Unload'; Target = ''; Value = '' }
        } elseif ($action -cmatch '^mc use ([a-z0-9_-]{1,32}) ((?!\S*\.\.)[A-Za-z0-9._@][A-Za-z0-9._/@-]{0,119})$') {
            $id = Find-McService $Matches[1]; $key = Find-McModel $Matches[2]
            if ($id -and $key -and $id -ne 'lmstudio') { $Mc = @{ Kind = 'SwitchModel'; Target = $id; Value = $key } }
        } elseif ($action -cmatch '^mc game (on|off)$') {
            $Mc = @{ Kind = 'Game'; Target = ''; Value = $Matches[1] }
        } elseif ($action -cmatch '^mc (open|close) ([a-z0-9_-]{1,32})$') {
            $id = Find-McService $Matches[2]
            if ($id -and $id -ne 'lmstudio') { $Mc = @{ Kind = $(if ($Matches[1] -eq 'open') { 'Open' } else { 'Close' }); Target = $id; Value = '' } }
        } elseif ($action -ceq 'mc models') {
            $Mc = @{ Kind = 'Models'; Target = ''; Value = '' }
        }
    } catch { $Mc = $null }
    if ($Mc) { $Allowed += $action }
}
if ($Allowed -cnotcontains $action) {
    # Only the length is logged: the text itself came from outside.
    Write-Log "REFUSED (not on the list), $($action.Length) characters"
    [Console]::Error.WriteLine('netsentry-pc-agent: that action is not on the list')
    exit 64
}

try {
    switch -Regex ($action) {
        '^status$'    { Out-Json (Get-Status) }
        '^anydesk '   { Out-Json (Invoke-AnyDesk $action) }
        '^backup '    { Out-Json (Invoke-Backup $action $StdIn) }
        '^share [a-z0-9-]+ (on|off)$' {
            $on = ($Matches[1] -eq 'on')
            Invoke-TrackedAction -Kind PageShare -Target $SharePage -Value $(if ($on) { 'true' } else { 'false' }) -Source 'netsentry' | Out-Null
            Write-Log "share $SharePage -> $on"
            Get-MissionControlSummary | ConvertTo-Json -Depth 5 -Compress
        }
        '^mc ' {
            if ($Mc.Kind -eq 'Models') {
                $agents = [ordered]@{}
                foreach ($s in @(Get-ShownServices)) {
                    if ($s.Remote -or ([string]$s.Id) -eq 'lmstudio') { continue }
                    try { $agents[[string]$s.Id] = @(Get-AvailableModels | ForEach-Object { [string]$_ }) } catch { }
                }
                $models = @(Get-ModelCatalogCached | ForEach-Object { [ordered]@{ Key = [string]$_.Key; SizeMB = [int]([double]$_.SizeBytes / 1MB) } })
                ([ordered]@{ Models = $models; Agents = $agents; GameAutoFree = [bool](Get-GameAutoFree) }) | ConvertTo-Json -Depth 5 -Compress
            } else {
                $limits = @{ Start = 120; Restart = 150; StartAll = 180; Load = 150; SwitchModel = 150 }
                if ($Mc.Kind -eq 'Game') {
                    Set-GameAutoFree -Enabled ($Mc.Value -eq 'on') | Out-Null
                } elseif ($Mc.Kind -eq 'Open') {
                    Invoke-McDetached 'Start' $Mc.Target '' 120
                    foreach ($pid_ in (Get-McPageIds $Mc.Target)) {
                        Invoke-TrackedAction -Kind PageShare -Target $pid_ -Value 'true' -Source 'netsentry' | Out-Null
                    }
                } elseif ($Mc.Kind -eq 'Close') {
                    foreach ($pid_ in (Get-McPageIds $Mc.Target)) {
                        Invoke-TrackedAction -Kind PageShare -Target $pid_ -Value 'false' -Source 'netsentry' | Out-Null
                    }
                    Invoke-TrackedAction -Kind Stop -Target $Mc.Target -Source 'netsentry' | Out-Null
                } elseif ($limits.ContainsKey($Mc.Kind)) {
                    Invoke-McDetached $Mc.Kind $Mc.Target $Mc.Value $limits[$Mc.Kind]
                } else {
                    Invoke-TrackedAction -Kind $Mc.Kind -Target $Mc.Target -Value $Mc.Value -Source 'netsentry' | Out-Null
                }
                Write-Log "$action"
                Get-MissionControlSummary | ConvertTo-Json -Depth 5 -Compress
            }
        }
        '^summary$'   { Import-Module $Core -Force 3>$null; Get-MissionControlSummary | ConvertTo-Json -Depth 5 -Compress }   # read-only, AI Mission Control 0.5.0+
        '^(start|stop) ([a-z0-9_-]+)$' { $r = Invoke-Service $Matches[1] $Matches[2]; Write-Log "$action -> running=$($r.running)"; Out-Json $r }
        '^free-vram$' { Write-Log $action; Out-Json (Invoke-FreeVram) }
        '^shutdown$'  { Write-Log $action; shutdown.exe /s /t 15 /c "Shut down by NetSentry" | Out-Null; Out-Json ([ordered]@{ ok = $true; in_seconds = 15 }) }
        '^restart$'   { Write-Log $action; shutdown.exe /r /t 15 /c "Restarted by NetSentry" | Out-Null; Out-Json ([ordered]@{ ok = $true; in_seconds = 15 }) }
        '^cancel$'    { Write-Log $action; shutdown.exe /a 2>$null | Out-Null; Out-Json ([ordered]@{ ok = $true }) }
        '^hibernate$' { Write-Log $action; Out-Json ([ordered]@{ ok = $true }); [Console]::Out.Flush(); shutdown.exe /h | Out-Null }
        '^sleep$' {
            # Answer first: the connection goes down with the PC.
            Write-Log $action
            Out-Json ([ordered]@{ ok = $true }); [Console]::Out.Flush()
            Add-Type -AssemblyName System.Windows.Forms
            [void][System.Windows.Forms.Application]::SetSuspendState('Suspend', $false, $false)
        }
    }
} catch {
    # An AnyDesk error text could quote a line of its logs: only its type is noted.
    $why = if ($action -clike 'anydesk *') { $_.Exception.GetType().Name } else { $_.Exception.Message }
    Write-Log "$action FAILED: $why"
    [Console]::Error.WriteLine("netsentry-pc-agent: $action failed")
    exit 1
}

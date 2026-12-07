# NetSentry AnyDesk reporter
#
# Tells NetSentry, over Tailscale only, whether AnyDesk is open on this PC and who is
# connected. It runs in the owner's own account without administrator rights, listens
# on nothing, reads only this account's AnyDesk folder, and never starts, stops or
# changes AnyDesk. The answer to a report is not looked at beyond its status: there is
# nothing NetSentry could tell it to do.
#
# install.ps1 copies it next to an unmodified pc-agent.ps1, whose functions read
# AnyDesk's files. Everything it keeps is in its own folder:
#   connection.dat  address, port and token, encrypted by Windows for this account
#   anydesk.key     key of the settings' fingerprint; never leaves this PC
#   reporter.log    what happened; no ids, names, addresses or tokens
#   running.lock    held while it runs (one at a time)      stop  asks it to end
#
# Windows PowerShell 5.1. Keep this file ASCII-only: 5.1 reads a script without a BOM
# in the system code page.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$RpInstalled = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'NetSentry\anydesk-reporter'
$RpFolder = $PSScriptRoot               # install.ps1 and uninstall.ps1 work on $RpInstalled
$RpFiles = @('reporter.ps1', 'pc-agent.ps1', 'uninstall.ps1', 'window.ps1')
$RpTask = 'NetSentry AnyDesk reporter'
$RpLogMax = 64KB
$RpLookEvery = 10                       # seconds between two glances
$RpLookAgain = 60                       # while AnyDesk runs: a full look at least this often
$RpReportEvery = 290                    # without a change; NetSentry expects 5 minutes
$RpWaitFirst = 15
$RpWaitMax = 300
$RpWaitUnknown = 3600                   # NetSentry no longer knows this PC
$RpHttpSeconds = 15
$RpStopSeconds = 45                     # a running one may be in the middle of a request
$RpPurpose = [Text.Encoding]::ASCII.GetBytes('netsentry-anydesk-reporter/1')

# ================================ small things ================================

function Get-RpNow { return [DateTime]::UtcNow }

# Only fixed words, HTTP states and names of error types go in here.
function Write-RpLog([string]$text) {
    try {
        $log = Join-Path $RpFolder 'reporter.log'
        if ((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt $RpLogMax) {
            Move-Item -LiteralPath $log -Destination "$log.1" -Force
        }
        Add-Content -LiteralPath $log -Value ('{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $text) -Encoding UTF8
    } catch { }
}

function Get-RpErrorName($record) { return $record.Exception.GetBaseException().GetType().Name }

# Full control for this account, SYSTEM and Administrators; nothing from the folder above.
function New-RpRights {
    $rights = New-Object Security.AccessControl.DirectorySecurity
    $rights.SetAccessRuleProtection($true, $false)
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    foreach ($sid in $me, (New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'),
                     (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544')) {
        $rights.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    return $rights
}

# True when only those three have rights on the folder.
function Test-RpRights([string]$folder) {
    $acl = [IO.Directory]::GetAccessControl($folder, 'Access')
    if (-not $acl.AreAccessRulesProtected) { return $false }
    $allowed = @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544')
    $found = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
    return ($found.Count -eq 3 -and -not @($found | Where-Object { $allowed -notcontains $_ }).Count)
}

# ============================== token and address =============================

function New-RpToken {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-RpSha256([byte[]]$bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ,$sha.ComputeHash($bytes) } finally { $sha.Dispose() }
}

function Get-RpTokenHash([string]$token) {
    return ([BitConverter]::ToString((Get-RpSha256 ([Text.Encoding]::ASCII.GetBytes($token)))) -replace '-', '').ToLowerInvariant()
}

function Save-RpConnection([string]$address, [int]$port, [string]$token) {
    Add-Type -AssemblyName System.Security
    $json = [ordered]@{ Address = $address; Port = $port; Token = $token } | ConvertTo-Json -Compress
    $secret = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($json), $RpPurpose, 'CurrentUser')
    $path = Join-Path $RpFolder 'connection.dat'
    [IO.File]::WriteAllBytes("$path.tmp", $secret)
    Move-Item -LiteralPath "$path.tmp" -Destination $path -Force
}

# Throws when it is missing, damaged or of another account.
function Read-RpConnection {
    Add-Type -AssemblyName System.Security
    $secret = [IO.File]::ReadAllBytes((Join-Path $RpFolder 'connection.dat'))
    $c = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($secret, $RpPurpose, 'CurrentUser')) | ConvertFrom-Json
    if (-not (Get-RpAddress $c.Address) -or [string]$c.Token -cnotmatch '\A[A-Za-z0-9_-]{43}\z' -or
        [int]$c.Port -lt 1 -or [int]$c.Port -gt 65535) { throw 'the connection file is damaged' }
    return $c
}

# The address when it is one of Tailscale's (100.64.0.0/10), else null. No names in here.
function Get-RpAddress([string]$text) {
    if ($text -cnotmatch '\A100\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\z') { return $null }
    if ([int]$Matches[1] -lt 64 -or [int]$Matches[1] -gt 127 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 255) { return $null }
    return [Net.IPAddress]::Parse("100.$([int]$Matches[1]).$([int]$Matches[2]).$([int]$Matches[3])")
}

# This PC's own address on the Tailscale adapter when the way to $to leads through it,
# else null. Other networks use 100.64.0.0/10 too: with Tailscale off, a stranger's router
# could answer there. Nothing is sent here.
function Get-RpSource([Net.IPAddress]$to, [int]$port) {
    $probe = New-Object Net.Sockets.Socket('InterNetwork', 'Dgram', 'Udp')
    try { $probe.Connect($to, $port); $from = $probe.LocalEndPoint.Address } catch { return $null } finally { $probe.Dispose() }
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ("$($nic.OperationalStatus)" -ne 'Up' -or $nic.Description -notlike 'Tailscale*') { continue }
        foreach ($a in $nic.GetIPProperties().UnicastAddresses) { if ($a.Address.Equals($from)) { return $from } }
    }
    return $null
}

# One request. @{ Status; Error; Body }: Status 0 = no answer (Error says why, in one of two
# fixed words). Plain sockets on purpose: no proxy, no redirect, no name lookup, and bound to
# the Tailscale adapter's address, so it cannot leave through another network.
function Invoke-RpRequest([string]$address, [int]$port, [string]$method, [string]$path, [string]$token, [string]$json, [int]$seconds = $RpHttpSeconds) {
    $to = Get-RpAddress $address
    if (-not $to) { throw 'not a Tailscale address' }
    $from = Get-RpSource $to $port
    if (-not $from) { return @{ Status = 0; Error = 'tailscale-off'; Body = '' } }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $client = $null
    try {
        $client = New-Object Net.Sockets.TcpClient((New-Object Net.IPEndPoint($from, 0)))
        $going = $client.BeginConnect($to, $port, $null, $null)
        if (-not $going.AsyncWaitHandle.WaitOne($seconds * 1000)) { return @{ Status = 0; Error = 'no-answer'; Body = '' } }
        $client.EndConnect($going)
        $body = [Text.Encoding]::UTF8.GetBytes($json)
        $head = "$method $path HTTP/1.1`r`nHost: ${address}:$port`r`nConnection: close`r`n"
        if ($token) { $head += "Authorization: Bearer $token`r`n" }
        if ($method -ceq 'POST') { $head += "Content-Type: application/json`r`nContent-Length: $($body.Length)`r`n" }
        $bytes = [Text.Encoding]::ASCII.GetBytes("$head`r`n") + $body
        $client.SendTimeout = $seconds * 1000
        $stream = $client.GetStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $buffer = New-Object byte[] 16384
        $n = 0
        while ($n -lt $buffer.Length) {
            $left = $seconds * 1000 - $watch.ElapsedMilliseconds
            if ($left -le 0) { return @{ Status = 0; Error = 'no-answer'; Body = '' } }
            $client.ReceiveTimeout = [int]$left
            $got = $stream.Read($buffer, $n, $buffer.Length - $n)
            if ($got -le 0) { break }
            $n += $got
        }
        $text = [Text.Encoding]::UTF8.GetString($buffer, 0, $n)
        if ($text -cnotmatch '\AHTTP/1\.[01] ([0-9]{3}) ') { return @{ Status = 0; Error = 'no-answer'; Body = '' } }
        $status = [int]$Matches[1]
        $at = $text.IndexOf("`r`n`r`n")
        $rest = $(if ($at -ge 0) { $text.Substring($at + 4) } else { '' })
        $why = ''
        if ($status -ne 200 -and $rest -cmatch '"Error":"([a-z-]{1,32})"') { $why = $Matches[1] }
        return @{ Status = $status; Error = $why; Body = $rest }
    } catch {
        return @{ Status = 0; Error = 'no-answer'; Body = '' }
    } finally { if ($client) { $client.Close() } }
}

# ============================= ending and removing ============================

function Open-RpLock {
    try { return [IO.File]::Open((Join-Path $RpFolder 'running.lock'), 'OpenOrCreate', 'ReadWrite', 'None') } catch { return $null }
}

function Get-RpTask {
    try { return Get-ScheduledTask -TaskName $RpTask -TaskPath '\' -ErrorAction Stop } catch { return $null }
}

# Asks a running reporter to end and waits for it. False: it still runs.
function Stop-RpReporter {
    if (-not (Test-Path -LiteralPath $RpFolder -PathType Container)) { return $true }
    $stop = Join-Path $RpFolder 'stop'
    [IO.File]::WriteAllBytes($stop, (New-Object byte[] 0))
    for ($i = 0; $i -le $RpStopSeconds; $i++) {
        $lock = Open-RpLock
        if ($lock) { $lock.Dispose(); return $true }
        if ($i -eq $RpStopSeconds - 5) { try { Stop-ScheduledTask -TaskName $RpTask -TaskPath '\' -ErrorAction Stop } catch { } }
        Start-Sleep -Seconds 1
    }
    return $false
}

# Task, token and files. Only files this program makes are deleted. Returns what is left.
function Remove-RpAll {
    $left = @()
    if (Get-RpTask) {
        try { Unregister-ScheduledTask -TaskName $RpTask -TaskPath '\' -Confirm:$false -ErrorAction Stop | Out-Null } catch { $left += "the task `"$RpTask`"" }
    }
    $item = Get-Item -LiteralPath $RpFolder -Force -ErrorAction SilentlyContinue
    if (-not $item) { return ,$left }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return ,($left + "the folder $RpFolder (it is a link)") }
    # The token goes first, whether or not the program can be ended.
    foreach ($name in 'connection.dat', 'connection.dat.tmp') { try { [IO.File]::Delete((Join-Path $RpFolder $name)) } catch { $left += $name } }
    [void](Stop-RpReporter)
    $away = [IO.Path]::GetTempPath()                         # a folder in use cannot be deleted
    Set-Location -LiteralPath $away; [Environment]::CurrentDirectory = $away
    $names = $RpFiles + @($RpFiles | ForEach-Object { "$_.new" }) + 'anydesk.key', 'reporter.log', 'reporter.log.1', 'running.lock', 'stop'
    $names += @([IO.Directory]::GetFiles($RpFolder, 'anydesk.key.*.tmp') | ForEach-Object { [IO.Path]::GetFileName($_) })
    foreach ($name in $names) { try { [IO.File]::Delete((Join-Path $RpFolder $name)) } catch { $left += $name } }
    foreach ($folder in $RpFolder, (Split-Path -Parent $RpFolder)) {
        try { if (-not @([IO.Directory]::GetFileSystemEntries($folder)).Count) { [IO.Directory]::Delete($folder) } } catch { }
    }
    if (-not $left.Count -and (Test-Path -LiteralPath $RpFolder) -and @([IO.Directory]::GetFileSystemEntries($RpFolder)).Count) { $left += "other files in $RpFolder" }
    return ,$left
}

# install.ps1 and uninstall.ps1 load what is above.
$RpLoad = Get-Variable -Name ReporterLoadOnly -ValueOnly -ErrorAction SilentlyContinue
if ($RpLoad -eq 'common') { return }

# =================================== looking ==================================

$NetSentryLoadOnly = $true
. (Join-Path $PSScriptRoot 'pc-agent.ps1')

$AdPortable = $true                     # its processes are called differently; no service
$AdKeyFile = Join-Path $RpFolder 'anydesk.key'
$RpProfile = [Environment]::GetFolderPath('UserProfile')

# Only this account: the other profiles cannot be read without administrator rights.
function Get-AdProfileRoots { $RpProfile }
function Write-Log([string]$text) { Write-RpLog $text }

# Checking a signature reads the whole program: once for each file, until it changes.
$RpSigned = @{}
$RpGetProgram = ${function:Get-AdProgram}
function Get-AdProgram([string]$commandLine) {
    $key = $commandLine
    try {
        if ($commandLine -match '^"([^"]+)"') { $f = New-Object IO.FileInfo $Matches[1]; $key += "|$($f.Length)|$($f.LastWriteTimeUtc.Ticks)" }
    } catch { }
    if (-not $RpSigned.ContainsKey($key)) {
        if ($RpSigned.Count -gt 20) { $RpSigned.Clear() }
        $RpSigned[$key] = & $RpGetProgram $commandLine
    }
    return $RpSigned[$key]
}

function Get-RpAnyDeskIds {
    foreach ($p in [Diagnostics.Process]::GetProcessesByName('AnyDesk')) { $p.Id; $p.Dispose() }
}

# A glance that costs next to nothing: which AnyDesk processes run, and how long its files
# are. Only when this changes is AnyDesk's log read.
function Get-RpGlance {
    $ids = @(Get-RpAnyDeskIds | Sort-Object)
    $marks = @("$ids")
    foreach ($name in 'ad.trace', 'connection_trace.txt', 'system.conf', 'service.conf') {
        $path = [IO.Path]::Combine($RpProfile, 'AppData\Roaming\AnyDesk', $name)
        $mark = '-'
        if ([IO.File]::Exists($path)) {
            try {       # opened: Windows tells the length of a file in use late otherwise
                $f = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite, Delete')
                try { $mark = "$($f.Length)" } finally { $f.Dispose() }
                $mark += "/$([IO.File]::GetLastWriteTimeUtc($path).Ticks)"
            } catch { $mark = '?' }
        }
        $marks += $mark
    }
    return @{ Key = ($marks -join '|'); Running = [bool]$ids.Count }
}

# What has to change for a report at once. The link to AnyDesk's network comes and goes.
function Get-RpChangeKey($status) {
    $copy = [ordered]@{}
    foreach ($name in $status.Keys) { if ($name -notin 'time', 'online', 'processes') { $copy[$name] = $status[$name] } }
    return (Out-Json $copy)
}

# ================================== reporting =================================

function New-RpState($connection) {
    $never = [DateTime]::MinValue
    return @{ To = $connection; Sent = ''; SentAt = $never; Glance = ''; LookedAt = $never
              TryAt = $never; Wait = 0; Unknown = $false; LastStep = (Get-RpNow); Said = '' }
}

function Write-RpOnce($s, [string]$text) {
    if ($s.Said -cne $text) { $s.Said = $text; Write-RpLog $text }
}

function Set-RpFailed($s, $answer) {
    $s.SentAt = [DateTime]::MinValue                         # the next try sends in any case
    $s.Wait = $(if ($s.Wait) { [Math]::Min($RpWaitMax, $s.Wait * 2) } else { $RpWaitFirst })
    $s.Unknown = ($answer.Status -eq 401)
    if ($s.Unknown) {
        $s.Wait = $RpWaitUnknown
        Write-RpOnce $s 'NetSentry does not know this PC any more (401). Trying once an hour. To connect it again, run install.ps1.'
    } elseif ($answer.Status -lt 0) {
        Write-RpOnce $s "AnyDesk could not be looked at ($($answer.Error)). Trying again, at least every 5 minutes."
    } elseif ($answer.Status -eq 0) {
        Write-RpOnce $s "no connection ($($answer.Error)). Trying again, at least every 5 minutes."
    } else {
        if ($answer.Status -eq 429) { $s.Wait = [Math]::Max(60, $s.Wait) }
        Write-RpOnce $s "the report was not taken ($($answer.Status) $($answer.Error)). Trying again, at least every 5 minutes."
    }
    $s.TryAt = (Get-RpNow).AddSeconds($s.Wait)
}

# One step: a glance, a look when something changed, a report when there is a reason.
function Step-Reporter($s) {
    $now = Get-RpNow
    $gap = ($now - $s.LastStep).TotalSeconds
    $s.LastStep = $now
    if ($gap -lt 0 -or $gap -gt 90) {                        # it slept, or the clock was changed
        $s.Glance = ''; $s.SentAt = [DateTime]::MinValue
        if (-not $s.Unknown -or $gap -lt 0) { $s.TryAt = [DateTime]::MinValue; $s.Wait = 0 }
    }
    if ($now -lt $s.TryAt) { return }
    $glance = Get-RpGlance
    $due = ($now - $s.SentAt).TotalSeconds -ge $RpReportEvery
    if (-not $due -and $glance.Key -ceq $s.Glance -and
        (-not $glance.Running -or ($now - $s.LookedAt).TotalSeconds -lt $RpLookAgain)) { return }
    $status = Get-AdStatus
    $s.LookedAt = $now
    $key = Get-RpChangeKey $status
    if ($due -or $key -cne $s.Sent) {
        $answer = Invoke-RpRequest $s.To.Address $s.To.Port 'POST' '/v1/report/anydesk' $s.To.Token (Out-Json $status)
        if ($answer.Status -ne 200) { Set-RpFailed $s $answer; return }
        $s.Sent = $key; $s.SentAt = $now; $s.Wait = 0; $s.Unknown = $false
        Write-RpOnce $s 'reports arrive'
    }
    $s.Glance = $glance.Key                                  # from before the look: nothing is missed
}

function Start-Reporter {
    $lock = Open-RpLock
    if (-not $lock) { return }                               # another one runs
    $stop = Join-Path $RpFolder 'stop'
    try {
        try { $connection = Read-RpConnection } catch {
            Write-RpLog "the connection could not be read ($(Get-RpErrorName $_)). Run install.ps1 again."
            return
        }
        try { [Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'BelowNormal' } catch { }
        Write-RpLog 'started'
        $s = New-RpState $connection
        while (-not [IO.File]::Exists($stop)) {
            try { Step-Reporter $s } catch {
                # The text of an error could hold a line of AnyDesk's log: only its type.
                Set-RpFailed $s @{ Status = -1; Error = (Get-RpErrorName $_) }
            }
            Start-Sleep -Seconds $RpLookEvery
        }
        Write-RpLog 'stopped'
    } finally { $lock.Dispose() }
}

if ($RpLoad -eq 'all') { return }                            # the tests
Start-Reporter

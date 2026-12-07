# Connects this PC to NetSentry and installs the AnyDesk reporter for this account.
#
# Right-click it and choose "Run with PowerShell". One window asks for NetSentry's
# machine and the code from Telegram (/integrations, Add, AnyDesk on another PC).
# Nothing is written before the owner has tapped Allow there, so cancelling leaves
# nothing behind. Run it again to update the files or to connect again; uninstall.ps1
# removes everything. No administrator rights. Keep this file ASCII-only.

$ErrorActionPreference = 'Stop'

$InLoad = Get-Variable -Name InstallerLoadOnly -ValueOnly -ErrorAction SilentlyContinue
$ReporterLoadOnly = 'common'
. (Join-Path $PSScriptRoot 'reporter.ps1')

$InSource = $PSScriptRoot
$RpFolder = $RpInstalled
$InTitle = 'NetSentry: AnyDesk reporter'
$InApp = 'AnyDesk reporter'             # how the question in Telegram calls it
$InPort = 8790

# ================================= connecting =================================

# The machine's Tailscale address, looked up once: the reporter keeps the address, so a
# name that later leads somewhere else changes nothing. Null when there is none.
function Find-InMachine([string]$text) {
    $text = $text.Trim()
    $ip = Get-RpAddress $text
    if ($ip) { return "$ip" }
    if ($text -notmatch '\A[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9.])?\z' -or $text -match '\A[0-9.]+\z') { return $null }
    try { $found = @([Net.Dns]::GetHostAddresses($text)) } catch { return $null }
    foreach ($a in $found) { if (Get-RpAddress "$a") { return "$a" } }
    return $null
}

# The six digits, calculated here: they vouch for this PC's own token.
function Get-InNumber([string]$pairing, [string]$tokenHash, [string]$stableId) {
    $bytes = New-Object Collections.Generic.List[byte]
    $bytes.AddRange([Text.Encoding]::ASCII.GetBytes('netsentry-pair/1'))
    foreach ($part in $pairing, $tokenHash, $stableId) {
        $raw = [Text.Encoding]::UTF8.GetBytes($part)
        $length = [BitConverter]::GetBytes([int]$raw.Length)
        [Array]::Reverse($length)
        $bytes.AddRange($length); $bytes.AddRange($raw)
    }
    $hash = Get-RpSha256 $bytes.ToArray()
    $n = 0
    for ($i = 0; $i -lt 8; $i++) { $n = ($n * 256 + $hash[$i]) % 1000000 }
    return ('{0:d3} {1:d3}' -f [int][Math]::Floor($n / 1000), [int]($n % 1000))
}

function Get-InRefusal($answer) {
    switch ($answer.Error) {
        'tailscale-off'   { return 'Tailscale is not connected on this PC, or the way to that machine does not go through it. Connect Tailscale, then try again.' }
        'no-answer'       { return 'That machine does not answer. Check its name and the port, and that NetSentry''s read service runs there.' }
        'wrong-code'      { return 'The code is not right. Five wrong tries end it.' }
        'no-pairing'      { return 'No code is open there: it ended, was used or cancelled. Get a new one in Telegram.' }
        'wrong-role'      { return 'That code is for another kind of program. In Telegram choose Add, then "AnyDesk on another PC".' }
        'unknown-machine' { return 'NetSentry does not accept this PC: it must be signed in to Tailscale as the same user.' }
        'rate-limited'    { return 'Too many tries. Wait a while, at most an hour.' }
        'not-found'       { return 'NetSentry''s read service there is too old. Update it first (deploy/install-read-service.sh).' }
        'not-ready'       { return 'NetSentry is not ready there. Try again in a minute.' }
    }
    return "It did not work (answer $($answer.Status)). Try again in a minute."
}

# Sends the code and the hash of a new token. @{ Ok; Text; Number; Address; Port; Token }
function Start-InPairing([string]$machine, [string]$port, [string]$code) {
    $no = { param($text) @{ Ok = $false; Text = $text } }
    $code = ($code -replace '[\s-]', '').ToUpperInvariant()
    if ($code -cnotmatch '\A[A-Z0-9]{8}\z') { return (& $no 'The code has 8 letters and digits, like ACDE-3467.') }
    if ($port.Trim() -notmatch '\A[0-9]{1,5}\z' -or [int]$port -lt 1 -or [int]$port -gt 65535) { return (& $no 'The port is a number, usually 8790.') }
    $address = Find-InMachine $machine
    if (-not $address) { return (& $no 'No Tailscale machine with that name was found. Type the name as Telegram shows it, or its address (100...).') }
    $token = New-RpToken
    $hash = Get-RpTokenHash $token
    $json = [ordered]@{ Code = $code; App = $InApp; TokenHash = $hash } | ConvertTo-Json -Compress
    $answer = Invoke-RpRequest $address ([int]$port) 'POST' '/v1/report/pair' '' $json
    if ($answer.Status -ne 202) { return (& $no (Get-InRefusal $answer)) }
    try {
        $data = $answer.Body | ConvertFrom-Json
        $number = Get-InNumber ([string]$data.PairingId) $hash ([string]$data.StableID)
    } catch { return (& $no 'The answer could not be read.') }
    return @{ Ok = $true; Text = ''; Number = $number; Address = $address; Port = [int]$port; Token = $token }
}

# pending | allowed | refused | expired; '' = no answer this time, ask again.
function Get-InPairingState($pairing) {
    $answer = Invoke-RpRequest $pairing.Address $pairing.Port 'GET' '/v1/report/pair' $pairing.Token '' 5
    if ($answer.Status -eq 401) { return 'expired' }
    if ($answer.Status -ne 200) { return '' }
    if ($answer.Body -cmatch '"State":"(pending|allowed|refused|expired)"') { return $Matches[1] }
    return ''
}

# ================================= installing =================================

function Find-InAgent {
    foreach ($path in (Join-Path $InSource 'pc-agent.ps1'), (Join-Path $InSource '..\pc-agent\pc-agent.ps1')) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    return $null
}

function Test-InInstalled { return (Test-Path -LiteralPath (Join-Path $RpFolder 'connection.dat') -PathType Leaf) }

# The folder with its rights, before anything is in it. Files inside get the same rights.
function New-InFolder {
    foreach ($folder in (Split-Path -Parent $RpFolder), $RpFolder) {
        $there = Get-Item -LiteralPath $folder -Force -ErrorAction SilentlyContinue
        if ($there -and ($there.Attributes -band [IO.FileAttributes]::ReparsePoint -or -not $there.PSIsContainer)) { throw 'the folder is a link or a file' }
        if (-not $there) { [void][IO.Directory]::CreateDirectory($folder, (New-RpRights)) }
    }
    [IO.Directory]::SetAccessControl($RpFolder, (New-RpRights))
    foreach ($file in [IO.Directory]::GetFiles($RpFolder)) {  # rights given to one file go
        $plain = New-Object Security.AccessControl.FileSecurity
        $plain.SetAccessRuleProtection($false, $false)
        [IO.File]::SetAccessControl($file, $plain)
    }
    if (-not (Test-RpRights $RpFolder)) { throw 'the rights of the folder could not be set' }
}

# At log-on of this account, hidden, on battery too. The trigger repeats every 5 minutes
# and does nothing while the reporter runs: that is what starts it again if it dies.
# conhost.exe keeps Windows Terminal from opening a window for it.
function Register-InTask {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $system = [Environment]::SystemDirectory
    $shell = Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $RpFolder 'reporter.ps1'
    $arguments = "`"$shell`" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
    $action = New-ScheduledTaskAction -Execute (Join-Path $system 'conhost.exe') -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $me
    $trigger.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)).Repetition
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -Hidden -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
    $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $RpTask -TaskPath '\' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'Tells NetSentry if AnyDesk is open on this PC and who is connected.' -Force -ErrorAction Stop | Out-Null
    $task = Get-RpTask
    if (-not $task -or @($task.Actions).Count -ne 1 -or @($task.Actions)[0].Arguments -cne $arguments) { throw 'the task was not registered' }
}

function Test-InRunning {
    for ($i = 0; $i -lt 20; $i++) {
        $lock = Open-RpLock
        if (-not $lock) { return $true }
        $lock.Dispose()
        Start-Sleep -Seconds 1
    }
    return $false
}

# Puts everything in place and starts it. $pairing null: only newer files. Returns '' or
# what went wrong. A first installation that fails is taken back completely.
function Install-InReporter($pairing) {
    $had = Test-InInstalled
    $agent = Find-InAgent
    if (-not $agent) { return 'pc-agent.ps1 was not found. Keep the folders tools/anydesk-reporter and tools/pc-agent next to each other.' }
    try {
        New-InFolder
        if (-not (Stop-RpReporter)) { throw 'the old reporter does not end; restart Windows and try again' }
        if ($pairing) { Save-RpConnection $pairing.Address $pairing.Port $pairing.Token }
        foreach ($name in $RpFiles) {
            $from = $(if ($name -eq 'pc-agent.ps1') { $agent } else { Join-Path $InSource $name })
            $to = Join-Path $RpFolder $name
            if ([IO.Path]::GetFullPath($from) -eq [IO.Path]::GetFullPath($to)) { continue }
            # As new files: a copy would bring the mark "from the internet" along.
            [IO.File]::WriteAllBytes("$to.new", [IO.File]::ReadAllBytes($from))
            Move-Item -LiteralPath "$to.new" -Destination $to -Force
        }
        Register-InTask
        [IO.File]::Delete((Join-Path $RpFolder 'stop'))
        Start-ScheduledTask -TaskName $RpTask -TaskPath '\' -ErrorAction Stop
        if (-not (Test-InRunning)) { throw 'the reporter did not start' }
        return ''
    } catch {
        $why = $_.Exception.Message
        if (-not $had) { [void](Remove-RpAll) }
        else { try { [IO.File]::Delete((Join-Path $RpFolder 'stop')) } catch { } }
        return $why
    }
}

# ================================= the window =================================

$InHow = "In Telegram: /integrations, Add, AnyDesk on another PC, Get the code.`r`nType here what it shows."
$InDone = "Done. This PC now tells NetSentry if AnyDesk is open and who is connected.`r`n`r`n" +
          "- The program is in %LOCALAPPDATA%\NetSentry\anydesk-reporter. Only you, Windows and administrators can open that folder.`r`n" +
          "- It starts by itself when you sign in (task `"$RpTask`").`r`n" +
          "- It can see nothing in NetSentry and takes no commands.`r`n" +
          "- To remove it, run uninstall.ps1 in that folder."

function New-InWindow {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
    $f = New-Object Windows.Forms.Form
    $f.Text = $InTitle; $f.ClientSize = New-Object Drawing.Size(480, 380)
    $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.StartPosition = 'CenterScreen'
    $f.Font = New-Object Drawing.Font('Segoe UI', 10)
    $ui = @{ Form = $f; Pairing = $null; Finished = $false }
    $label = { param($text, $x, $y, $w, $h) $l = New-Object Windows.Forms.Label; $l.Text = $text; $l.SetBounds($x, $y, $w, $h); $f.Controls.Add($l); $l }
    $box = { param($text, $x, $y, $w) $b = New-Object Windows.Forms.TextBox; $b.Text = $text; $b.SetBounds($x, $y, $w, 26); $f.Controls.Add($b); $b }
    $button = { param($text, $x, $w) $b = New-Object Windows.Forms.Button; $b.Text = $text; $b.SetBounds($x, 336, $w, 32); $f.Controls.Add($b); $b }
    [void](& $label $InHow 16 14 448 44)
    [void](& $label "NetSentry's machine" 16 70 150 24); $ui.Machine = & $box '' 170 68 180
    [void](& $label 'Port' 362 70 40 24); $ui.Port = & $box "$InPort" 404 68 60
    [void](& $label 'Code' 16 106 150 24); $ui.Code = & $box '' 170 104 180
    $ui.Number = & $label '' 16 138 448 36
    $ui.Number.Font = New-Object Drawing.Font('Segoe UI', 18, [Drawing.FontStyle]::Bold)
    $ui.Text = & $label '' 16 178 448 150
    $ui.Update = & $button 'Only update the program' 16 190
    $ui.Connect = & $button 'Connect' 250 100
    $ui.Cancel = & $button 'Cancel' 364 100
    $ui.Update.Visible = Test-InInstalled
    if ($ui.Update.Visible) { $ui.Text.Text = 'This PC is connected already. Update the program, or connect it again with a new code.' }
    $f.AcceptButton = $ui.Connect; $f.CancelButton = $ui.Cancel
    $ui.Timer = New-Object Windows.Forms.Timer
    $ui.Timer.Interval = 2500
    return $ui
}

function Set-InBusy($ui, [bool]$busy) {
    foreach ($c in $ui.Machine, $ui.Port, $ui.Code, $ui.Connect, $ui.Update) { $c.Enabled = -not $busy }
}

function Show-InText($ui, [string]$text) { $ui.Text.Text = $text; $ui.Form.Refresh() }

function Complete-InWindow($ui, [string]$problem, [string]$advice) {
    $ui.Finished = $true
    $ui.Number.Visible = $false
    $ui.Text.SetBounds(16, 138, 448, 194)
    Show-InText $ui $(if ($problem) { "It was NOT finished: $problem`r`n`r`n$advice" } else { $InDone })
    $ui.Cancel.Text = 'Close'; $ui.Cancel.Enabled = $true
    foreach ($c in $ui.Connect, $ui.Update) { $c.Visible = $false }
}

function Invoke-InConnect($ui) {
    Set-InBusy $ui $true
    Show-InText $ui 'Connecting...'
    $p = Start-InPairing $ui.Machine.Text $ui.Port.Text $ui.Code.Text
    if (-not $p.Ok) { Show-InText $ui $p.Text; Set-InBusy $ui $false; return }
    $ui.Pairing = $p
    $ui.Number.Text = $p.Number
    Show-InText $ui "Found at $($p.Address), port $($p.Port).`r`nTelegram now shows a number. If it is the same as this one, tap Allow there. If not, tap Refuse."
    $ui.Timer.Start()
}

function Invoke-InPoll($ui) {
    $ui.Timer.Stop()                                         # one question at a time
    $state = Get-InPairingState $ui.Pairing
    if ($state -in 'pending', '') { $ui.Timer.Start(); return }
    if ($state -ne 'allowed') {
        $ui.Pairing = $null; $ui.Number.Text = ''; $ui.Code.Text = ''
        Show-InText $ui $(if ($state -eq 'refused') { 'It was refused in Telegram. Nothing was installed or changed.' } else { 'Nobody allowed it in time. Nothing was installed or changed. Get a new code to try again.' })
        Set-InBusy $ui $false
        return
    }
    $ui.Cancel.Enabled = $false
    Show-InText $ui 'Allowed. Installing...'
    $problem = Install-InReporter $ui.Pairing
    $ui.Pairing = $null
    Complete-InWindow $ui $problem 'NetSentry already lists this PC. Run install.ps1 again, or remove it in Telegram: /integrations.'
}

function Invoke-InUpdate($ui) {
    Set-InBusy $ui $true
    $ui.Cancel.Enabled = $false
    Show-InText $ui 'Updating...'
    Complete-InWindow $ui (Install-InReporter $null) 'Run install.ps1 again.'
}

if ($InLoad -eq $true) { return }                            # uninstall.ps1 and the tests

Add-Type -AssemblyName System.Windows.Forms
$problem = ''
if ($PSVersionTable.PSEdition -ne 'Desktop') { $problem = 'Please start it with Windows PowerShell: right-click install.ps1 and choose "Run with PowerShell".' }
elseif (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $problem = 'Please start it without administrator rights, in the Windows account that uses AnyDesk.'
} elseif (-not (Find-InAgent)) { $problem = 'pc-agent.ps1 was not found. Keep the folders tools/anydesk-reporter and tools/pc-agent next to each other.' }
if ($problem) { [void][Windows.Forms.MessageBox]::Show("$problem`r`n`r`nNothing was changed.", $InTitle); return }

$Ui = New-InWindow
$failed = { $Ui.Timer.Stop(); Complete-InWindow $Ui $_.Exception.Message 'Run install.ps1 again.' }
$Ui.Connect.Add_Click({ try { Invoke-InConnect $Ui } catch { & $failed } })
$Ui.Update.Add_Click({ try { Invoke-InUpdate $Ui } catch { & $failed } })
$Ui.Timer.Add_Tick({ try { Invoke-InPoll $Ui } catch { & $failed } })
$Ui.Cancel.Add_Click({ $Ui.Form.Close() })
$Ui.Form.Add_FormClosing({ if (-not $Ui.Cancel.Enabled) { $_.Cancel = $true } else { $Ui.Timer.Stop() } })
[void]$Ui.Form.ShowDialog()
if ($Ui.Finished) { Write-Host $Ui.Text.Text }
else {
    Write-Host 'Cancelled. Nothing was installed or changed on this PC.'
    if ($Ui.Pairing) { [void][Windows.Forms.MessageBox]::Show("Cancelled. Nothing was installed or changed on this PC.`r`n`r`nIn Telegram, tap Refuse. If you tapped Allow already, remove this PC there: /integrations.", $InTitle) }
}

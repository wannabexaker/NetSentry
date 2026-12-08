# Connects this PC to NetSentry and installs the AnyDesk reporter for this account.
#
# Right-click it and choose "Run with PowerShell". One window finds NetSentry's
# machine and asks for the code from Telegram (/integrations, Add, AnyDesk on another PC).
# Nothing is written before the owner has tapped Allow there, so cancelling leaves
# nothing behind. Run it again to update the files or to connect again; uninstall.ps1
# removes everything. No administrator rights. Keep this file ASCII-only.

$ErrorActionPreference = 'Stop'

$InLoad = Get-Variable -Name InstallerLoadOnly -ValueOnly -ErrorAction SilentlyContinue
$ReporterLoadOnly = 'common'
. (Join-Path $PSScriptRoot 'reporter.ps1')
$InSource = $PSScriptRoot

# A file that belongs to several tools: next to this script, or in its own folder of tools/.
function Find-InShared([string]$name, [string]$folder) {
    foreach ($path in (Join-Path $InSource $name), (Join-Path $InSource "..\$folder\$name")) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    return $null
}

if (-not (Find-InShared 'window.ps1' 'common')) {            # there is no window to say it in
    [void](New-Object -ComObject WScript.Shell).Popup('window.ps1 was not found. Keep the folders tools/anydesk-reporter, tools/pc-agent and tools/common next to each other.', 0, 'NetSentry', 48)
    return
}
. (Find-InShared 'window.ps1' 'common')

$RpFolder = $RpInstalled
$InTitle = 'NetSentry - AnyDesk reporter'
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

function Find-InAgent { return (Find-InShared 'pc-agent.ps1' 'pc-agent') }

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
            $from = $(if ($name -eq 'pc-agent.ps1') { $agent } elseif ($name -eq 'window.ps1') { Find-InShared $name 'common' } else { Join-Path $InSource $name })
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

$InDone = "Done. This PC now tells NetSentry if AnyDesk is open and who is connected.`r`n`r`n" +
          "- The program is in %LOCALAPPDATA%\NetSentry\anydesk-reporter. Only you, Windows and administrators can open that folder.`r`n" +
          "- It starts by itself when you sign in (task `"$RpTask`").`r`n" +
          "- It can see nothing in NetSentry and takes no commands.`r`n" +
          "- To remove it, run uninstall.ps1 in that folder."

# NetSentry's machine, so that nobody has to type it: the one of this user's online Tailscale
# machines whose read service takes reporters. Only asks; no code or token is sent. Null
# when none or more than one answers.
function Find-InNetSentry {
    $exe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Tailscale\tailscale.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return $null }
    try {
        $status = (& $exe status --json 2>$null | Out-String) | ConvertFrom-Json
        $peers = @($status.Peer.PSObject.Properties | ForEach-Object { $_.Value } |
                   Where-Object { $_.Online -and $_.UserID -eq $status.Self.UserID -and $_.OS -eq 'linux' } | Select-Object -First 8)
        $found = @(foreach ($p in $peers) {
            $address = @($p.TailscaleIPs | Where-Object { Get-RpAddress $_ })[0]
            if (-not $address) { continue }
            $answer = Invoke-RpRequest $address $InPort 'GET' '/v1/report/pair' '' '' 2
            if ($answer.Status -eq 401 -and $answer.Error -ceq 'no-token') { @{ Name = ([string]$p.DNSName).Split('.')[0]; Address = "$address" } }
        })
        if ($found.Count -eq 1) { return $found[0] }
    } catch { }
    return $null
}

function New-InWindow {
    $pages = @"
<StackPanel x:Name="PageEnter">
  <TextBlock Style="{StaticResource Title}" Text="Connect this PC"/>
  <TextBlock x:Name="Intro" Style="{StaticResource Body}" Margin="0,6,0,20" Text="NetSentry will tell you when someone uses AnyDesk here."/>
  <Border Background="{StaticResource Field}" CornerRadius="10" Padding="16,13" Margin="0,0,0,20">
    <StackPanel>
      <TextBlock Style="{StaticResource Label}" Text="Get the code in Telegram"/>
      <TextBlock FontSize="14" Foreground="{StaticResource Text}" TextWrapping="Wrap" LineHeight="22"><Run Text="/integrations" Foreground="{StaticResource Green}"/><Run Text=" &#x203A; Add &#x203A; AnyDesk on another PC"/></TextBlock>
    </StackPanel>
  </Border>
  <TextBlock Style="{StaticResource Label}" Text="Code"/>
  <TextBox x:Name="Code" Height="62" FontSize="28" FontFamily="Cascadia Mono, Consolas" HorizontalContentAlignment="Center" CharacterCasing="Upper"
           MaxLength="12" Tag="ACDE-3467" AutomationProperties.Name="Code from Telegram"/>
  <TextBlock x:Name="Text" Style="{StaticResource Body}" Foreground="{StaticResource Warn}" Margin="0,10,0,0" AutomationProperties.LiveSetting="Assertive"/>
  <DockPanel x:Name="FoundRow" Margin="0,12,0,0">
    <Button x:Name="Change" Style="{StaticResource Link}" DockPanel.Dock="Right" Content="Change" Margin="0,-4,0,0"/>
    <TextBlock x:Name="Found" Style="{StaticResource Body}" FontSize="13" VerticalAlignment="Center" Text="Looking for NetSentry..."/>
  </DockPanel>
  <Grid x:Name="MachineRow" Margin="0,14,0,0" Visibility="Collapsed">
    <Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition Width="104"/></Grid.ColumnDefinitions>
    <StackPanel Margin="0,0,12,0"><TextBlock Style="{StaticResource Label}" Text="NetSentry's machine, as Telegram shows it"/>
      <TextBox x:Name="Machine" AutomationProperties.Name="NetSentry's machine"/></StackPanel>
    <StackPanel Grid.Column="1"><TextBlock Style="{StaticResource Label}" Text="Port"/><TextBox x:Name="Port" Text="$InPort" AutomationProperties.Name="Port"/></StackPanel>
  </Grid>
  <Button x:Name="Connect" Style="{StaticResource Main}" Content="Connect" IsDefault="True" Margin="0,20,0,0"/>
  <Button x:Name="Update" Style="{StaticResource Second}" Content="Only update the program" Margin="0,10,0,0" Visibility="Collapsed"/>
</StackPanel>
<StackPanel x:Name="PageCompare" Visibility="Collapsed">
  <TextBlock Style="{StaticResource Title}" Text="Does Telegram show this number?"/>
  <Border Background="{StaticResource Field}" CornerRadius="12" Margin="0,20" Padding="0,20">
    <TextBlock x:Name="Number" FontSize="46" FontFamily="Cascadia Mono, Consolas" FontWeight="SemiBold" Foreground="{StaticResource Green}" HorizontalAlignment="Center"/>
  </Border>
  <TextBlock Style="{StaticResource Body}"><Run Text="The same: " Foreground="{StaticResource Text}"/><Run Text="tap Allow there."/><LineBreak/><Run Text="Another one: " Foreground="{StaticResource Text}"/><Run Text="tap Refuse."/></TextBlock>
  <ProgressBar x:Name="Waiting" Style="{StaticResource Wait}" Margin="0,22,0,10"/>
  <TextBlock x:Name="Where" Style="{StaticResource Body}" FontSize="12"/>
  <Button x:Name="Cancel" Style="{StaticResource Second}" Content="Cancel" Margin="0,18,0,0"/>
</StackPanel>
<StackPanel x:Name="PageBusy" Visibility="Collapsed">
  <TextBlock x:Name="Busy" Style="{StaticResource Title}"/>
  <TextBlock Style="{StaticResource Body}" Margin="0,8,0,22" Text="This takes a few seconds."/>
  <ProgressBar Style="{StaticResource Wait}" Margin="0,0,0,10"/>
</StackPanel>
<StackPanel x:Name="PageDone" Visibility="Collapsed">
  $(Get-WnSign 'Green')
  <TextBlock Style="{StaticResource Title}" Margin="0,0,0,16" Text="This PC is connected"/>
  $(Get-WnPoint 'Telegram tells you when someone connects through AnyDesk.')
  $(Get-WnPoint 'It starts by itself when you sign in to Windows.')
  $(Get-WnPoint 'It sees nothing in NetSentry and takes no commands.')
  <TextBlock Style="{StaticResource Body}" FontSize="12.5" Margin="0,8,0,22" Text="See it or remove it in Telegram: /anydesk"/>
  <Button x:Name="Done" Style="{StaticResource Main}" Content="Done"/>
</StackPanel>
<StackPanel x:Name="PageProblem" Visibility="Collapsed">
  $(Get-WnSign 'Warn')
  <TextBlock Style="{StaticResource Title}" Text="It was not finished"/>
  <TextBlock x:Name="Problem" Style="{StaticResource Body}" Margin="0,10,0,24"/>
  <Button x:Name="CloseProblem" Style="{StaticResource Second}" Content="Close"/>
</StackPanel>
"@
    $ui = New-WnWindow $InTitle $pages
    $ui.Pairing = $null
    $ui.Timer = New-Object Windows.Threading.DispatcherTimer
    $ui.Timer.Interval = [TimeSpan]::FromMilliseconds(2500)
    if (Test-InInstalled) {
        Set-WnVisible $ui.Update $true
        $ui.Intro.Text = 'It is connected already. Update the program, or connect it again with a new code.'
    }
    Show-InText $ui ''
    return $ui
}

function Show-InText($ui, [string]$text) { $ui.Text.Text = $text; Set-WnVisible $ui.Text ([bool]$text) }

function Show-InMachine($ui) { Set-WnVisible $ui.FoundRow $false; Set-WnVisible $ui.MachineRow $true }

# ACDE3467 -> ACDE-3467 while it is typed or pasted.
function Format-InCode([string]$text) {
    $plain = $text.ToUpperInvariant() -creplace '[^A-Z0-9]', ''
    $plain = $plain.Substring(0, [Math]::Min(8, $plain.Length))
    if ($plain.Length -gt 4) { return $plain.Insert(4, '-') }
    return $plain
}

function Invoke-InSearch($ui) {
    $found = Find-InNetSentry
    if ($ui.Machine.Text) { return }                         # typed meanwhile
    if (-not $found) { Show-InMachine $ui; return }
    $ui.Machine.Text = $found.Address
    $ui.Found.Text = "NetSentry found on $($found.Name)"
}

function Complete-InWindow($ui, [string]$problem, [string]$advice) {
    $ui.Finished = $true; $ui.MayClose = $true
    if (-not $problem) { $ui.Said = $InDone; Show-WnPage $ui 'PageDone'; [void]$ui.Done.Focus(); return }
    $ui.Problem.Text = "$problem`r`n`r`n$advice"
    $ui.Said = "It was NOT finished: $($ui.Problem.Text)"
    Show-WnPage $ui 'PageProblem'
    [void]$ui.CloseProblem.Focus()
}

function Invoke-InConnect($ui) {
    Show-InText $ui ''
    $ui.Connect.IsEnabled = $false; $ui.Connect.Content = 'Connecting...'
    Update-WnWindow $ui
    try { $p = Start-InPairing $ui.Machine.Text $ui.Port.Text $ui.Code.Text } finally { $ui.Connect.IsEnabled = $true; $ui.Connect.Content = 'Connect' }
    if (-not $p.Ok) { Show-InText $ui $p.Text; [void]$ui.Code.Focus(); $ui.Code.SelectAll(); return }
    $ui.Pairing = $p
    $ui.Number.Text = $p.Number
    $ui.Where.Text = "NetSentry at $($p.Address), port $($p.Port)"
    Show-WnPage $ui 'PageCompare'
    $ui.Timer.Start()
}

function Invoke-InPoll($ui) {
    $ui.Timer.Stop()                                         # one question at a time
    $state = Get-InPairingState $ui.Pairing
    if ($state -in 'pending', '') { $ui.Timer.Start(); return }
    if ($state -ne 'allowed') {
        $ui.Pairing = $null; $ui.Number.Text = ''; $ui.Code.Text = ''
        Show-InText $ui $(if ($state -eq 'refused') { 'It was refused in Telegram. Nothing was installed or changed.' } else { 'Nobody allowed it in time. Nothing was installed or changed. Get a new code to try again.' })
        Show-WnPage $ui 'PageEnter'
        return
    }
    $ui.MayClose = $false
    $ui.Busy.Text = 'Allowed. Installing...'
    Show-WnPage $ui 'PageBusy'
    $problem = Install-InReporter $ui.Pairing
    $ui.Pairing = $null
    Complete-InWindow $ui $problem 'NetSentry already lists this PC. Run install.ps1 again, or remove it in Telegram: /integrations.'
}

function Invoke-InUpdate($ui) {
    $ui.MayClose = $false
    $ui.Busy.Text = 'Updating...'
    Show-WnPage $ui 'PageBusy'
    Complete-InWindow $ui (Install-InReporter $null) 'Run install.ps1 again.'
}

if ($InLoad -eq $true) { return }                            # the tests

$problem = ''
if ($PSVersionTable.PSEdition -ne 'Desktop') { $problem = 'Please start it with Windows PowerShell: right-click install.ps1 and choose "Run with PowerShell".' }
elseif (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $problem = 'Please start it without administrator rights, in the Windows account that uses AnyDesk.'
} elseif (-not (Find-InAgent)) { $problem = 'pc-agent.ps1 was not found. Keep the folders tools/anydesk-reporter and tools/pc-agent next to each other.' }
if ($problem) { Show-WnMessage $InTitle 'Warn' 'It cannot start like this' "$problem`r`n`r`nNothing was changed."; return }

$Ui = New-InWindow
$failed = { $Ui.Timer.Stop(); Complete-InWindow $Ui $_.Exception.Message 'Run install.ps1 again.' }
$Ui.Form.Add_ContentRendered({ [void]$Ui.Code.Focus(); Update-WnWindow $Ui; try { Invoke-InSearch $Ui } catch { Show-InMachine $Ui } })
$Ui.Code.Add_TextChanged({
    $nice = Format-InCode $Ui.Code.Text
    if ($nice -cne $Ui.Code.Text -and $Ui.Code.CaretIndex -eq $Ui.Code.Text.Length) { $Ui.Code.Text = $nice; $Ui.Code.CaretIndex = $nice.Length }
})
$Ui.Change.Add_Click({ Show-InMachine $Ui; [void]$Ui.Machine.Focus(); $Ui.Machine.SelectAll() })
$Ui.Connect.Add_Click({ try { Invoke-InConnect $Ui } catch { & $failed } })
$Ui.Update.Add_Click({ try { Invoke-InUpdate $Ui } catch { & $failed } })
$Ui.Timer.Add_Tick({ try { Invoke-InPoll $Ui } catch { & $failed } })
foreach ($b in $Ui.Cancel, $Ui.Done, $Ui.CloseProblem) { $b.Add_Click({ $Ui.Form.Close() }) }
$Ui.Form.Add_KeyDown({ param($sender, $e) if ("$($e.Key)" -eq 'Escape') { $Ui.Form.Close() } })
$Ui.Form.Add_Closed({ $Ui.Timer.Stop() })
[void]$Ui.Form.ShowDialog()
if ($Ui.Finished) { Write-Host $Ui.Said }
else {
    Write-Host 'Cancelled. Nothing was installed or changed on this PC.'
    if ($Ui.Pairing) { Show-WnMessage $InTitle 'Warn' 'Cancelled' "Nothing was installed or changed on this PC.`r`n`r`nIn Telegram, tap Refuse. If you tapped Allow already, remove this PC there: /integrations." }
}

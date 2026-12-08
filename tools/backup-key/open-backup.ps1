# Opens an encrypted copy of NetSentry's backup with the key from KeePassXC.
#
# Right-click it and choose "Run with PowerShell". It decrypts the file in memory, reads it
# to the end and says what is in it. That leaves nothing behind. If you want, it then
# unpacks it into a new folder that only your account can open. Started with the path of a
# file, that one is already chosen. Keep this file ASCII-only.

param([string]$Path)

$ErrorActionPreference = 'Stop'

$ObLoad = Get-Variable -Name OpenBackupLoadOnly -ValueOnly -ErrorAction SilentlyContinue
. (Join-Path $PSScriptRoot 'age.ps1')
if (-not $KyWindow) {
    [void](New-Object -ComObject WScript.Shell).Popup('window.ps1 was not found. Keep the folders tools/backup-key and tools/common next to each other.', 0, 'NetSentry', 48)
    return
}
. $KyWindow

$ObTitle = 'NetSentry - open a backup'
$ObMax = 1GB
$ObOnThisPc = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'NetSentry\backups'
$ObInv = [Globalization.CultureInfo]::InvariantCulture
$ObEpoch = New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)

# ================================= decrypting =================================

# Decrypts $path with $box.Key into $box.Plain (memory only). Returns '' or why not. age
# ends with an error when a single byte of the file was changed or is missing.
function Open-ObCopy([string]$age, [string]$path, $box, [scriptblock]$pump) {
    $box.Plain = $null
    if (-not [IO.File]::Exists($path)) { return 'Choose the backup file first.' }
    if ((New-Object IO.FileInfo $path).Length -gt $ObMax) { return 'That file is too large for a backup of NetSentry.' }
    if (-not $KySecretRe.IsMatch([string]$box.Key)) { return 'That is not the key. It begins with AGE-SECRET-KEY-1 and is in KeePassXC.' }
    $ask = @{ Key = $box.Key }
    $code = Invoke-KyAge $age "--decrypt --identity - `"$([IO.Path]::GetFullPath($path))`"" $ask $pump
    $ask.Key = $null
    if ($code -eq 0) { $box.Plain = $ask.Out; $box.Plain.Position = 0; return '' }
    $ask.Out.SetLength(0)
    if ($ask.Err -match 'no identity matched') { return 'This key does not open this file. Was it made for another key?' }
    if ($ask.Err -match 'failed to read header|unexpected intro|parsing age header') { return 'That is not an encrypted backup, or its beginning is damaged.' }
    return 'The file is damaged: it was changed or is not complete. Try another copy.'
}

# ================================ the archive =================================

# Fills $buffer up to $n bytes; returns how many there were.
function Read-ObBytes([IO.Stream]$from, [byte[]]$buffer, [int]$n) {
    $have = 0
    while ($have -lt $n) {
        $got = $from.Read($buffer, $have, $n - $have)
        if ($got -le 0) { break }
        $have += $got
    }
    return $have
}

function Get-ObField([byte[]]$head, [int]$at, [int]$n) { return [Text.Encoding]::UTF8.GetString($head, $at, $n).Split([char]0)[0] }

# Reads a .tar.gz to its last byte and calls $each with every file: name, size, time and a
# stream that holds its content. Throws when it is damaged, and for anything that is not a
# plain file unless $anything (the archive of another program, which is only read).
function Read-ObArchive([IO.Stream]$packed, [scriptblock]$each, [bool]$anything = $false) {
    $gz = New-Object IO.Compression.GZipStream($packed, [IO.Compression.CompressionMode]::Decompress, $true)
    $head = New-Object byte[] 512; $buffer = New-Object byte[] 1MB
    $extra = @{}
    try {
        while ($true) {
            if ((Read-ObBytes $gz $head 512) -ne 512) { throw 'the archive is cut off' }
            if ($head[0] -eq 0) { break }                    # the end of a whole archive
            if ((Get-ObField $head 257 5) -cne 'ustar') { throw 'not an archive of NetSentry' }
            $name = Get-ObField $head 0 100
            $prefix = Get-ObField $head 345 155
            if ($prefix) { $name = "$prefix/$name" }
            $octal = (Get-ObField $head 124 12).Trim()
            if ($octal -notmatch '\A[0-7]{1,12}\z') { throw 'a size cannot be read' }
            $size = [Convert]::ToInt64($octal, 8)
            $time = [long]0
            $octal = (Get-ObField $head 136 12).Trim()
            if ($octal -match '\A[0-7]{1,12}\z') { $time = [Convert]::ToInt64($octal, 8) }
            $type = [char]$head[156]
            if (-not $anything -and $type -cnotin [char]'0', [char]0, [char]'x') { throw 'the archive holds something that is not a file' }
            if ($type -ceq [char]'x') {
                if ($size -gt 64KB) { throw 'a name is too long' }
            } else {
                if ($extra.ContainsKey('path')) { $name = $extra['path'] }
                if ($extra.ContainsKey('size')) { $size = [long]::Parse($extra['size'], $ObInv) }
                $extra = @{}
            }
            if ($size -lt 0 -or $size -gt $ObMax) { throw 'a file is too large' }
            $content = New-Object IO.MemoryStream
            $left = $size
            while ($left -gt 0) {
                $got = Read-ObBytes $gz $buffer ([int][Math]::Min($buffer.Length, $left))
                if ($got -le 0) { throw 'the archive is cut off' }
                $content.Write($buffer, 0, $got); $left -= $got
            }
            $fill = [int]((512 - $size % 512) % 512)
            if ($fill -and (Read-ObBytes $gz $head $fill) -ne $fill) { throw 'the archive is cut off' }
            $content.Position = 0
            if ($type -ceq [char]'x') { $extra = Read-ObExtra $content.ToArray() }
            else { & $each $name $size $time $content }
            $content.Dispose()
        }
        while ($gz.Read($buffer, 0, $buffer.Length) -gt 0) { }       # Windows compares the checksum at the end
    } finally { $gz.Dispose() }
}

# The longer names and exact times that stand in front of a file: "<length> <key>=<value>\n".
function Read-ObExtra([byte[]]$bytes) {
    $found = @{}; $at = 0
    while ($at -lt $bytes.Length) {
        $space = [Array]::IndexOf($bytes, [byte]32, $at)
        if ($space -lt 0) { break }
        $n = [int][Text.Encoding]::ASCII.GetString($bytes, $at, $space - $at)
        if ($n -le $space - $at + 1 -or $at + $n -gt $bytes.Length) { throw 'a name cannot be read' }
        $pair = [Text.Encoding]::UTF8.GetString($bytes, $space + 1, $at + $n - $space - 2).Split([char[]]'=', 2)
        if ($pair.Count -eq 2) { $found[$pair[0]] = $pair[1] }
        $at += $n
    }
    return $found
}

# The parts of a name in the archive. Whoever has the public key could have made the file,
# so a name must not lead out of the folder.
function Split-ObName([string]$name) {
    $parts = $name.Split('/')
    if ($parts.Count -lt 2 -or $parts[0] -cnotin 'config', 'state', 'also' -or @($parts | Where-Object { $_ -in '', '.', '..' }).Count) {
        throw 'the archive holds a file NetSentry would not put there'
    }
    return $parts
}

# Checks all of it and fills $box.Report. Returns '' or what is wrong.
function Test-ObArchive($box) {
    $r = @{ Made = $null; Files = 0; Bytes = [long]0; Config = $false; Vault = $false; VaultKey = $false; Plugins = @{}; Also = @() }
    try {
        $bytes = New-Object byte[] 8                         # gzip notes when it was made
        $box.Plain.Position = 0
        if ((Read-ObBytes $box.Plain $bytes 8) -ne 8 -or $bytes[0] -ne 0x1f -or $bytes[1] -ne 0x8b) { throw 'it is not an archive' }
        $seconds = [BitConverter]::ToUInt32($bytes, 4)
        if ($seconds) { $r.Made = $ObEpoch.AddSeconds($seconds).ToLocalTime() }
        $box.Plain.Position = 0
        Read-ObArchive $box.Plain {
            param($name, $size, $time, $content)
            $parts = Split-ObName $name
            $r.Files++; $r.Bytes += $size
            if ($name -ceq 'config/config.yaml') { $r.Config = $true }
            elseif ($name -ceq 'config/secrets.enc') { $r.Vault = $true }
            elseif ($name -ceq 'config/secrets.key') { $r.VaultKey = $true }
            elseif ($parts[0] -ceq 'state') { $r.Plugins[$parts[1]] = $true }
            elseif ($parts[0] -ceq 'also') {
                $other = @{ Name = $parts[-1]; Size = $size; Files = 0; Whole = $true }
                if ($name -like '*.tar.gz') {
                    try { Read-ObArchive $content { $other.Files++ } $true } catch { $other.Whole = $false }
                }
                $r.Also += $other
            }
        }
    } catch {
        $box.Report = $null
        return "The file was opened, but the archive in it cannot be used: $($_.Exception.GetBaseException().Message)."
    }
    $box.Report = $r
    return ''
}

function Format-ObSize([long]$n) {
    if ($n -ge 1MB) { return ($n / 1MB).ToString('0.0', $ObInv) + ' MB' }
    return [Math]::Max(1, [Math]::Round($n / 1KB)).ToString($ObInv) + ' KB'
}

# What is in it, in plain words: @{ Good; Text } for each line.
function Get-ObLines($r) {
    if ($r.Config) { @{ Good = $true; Text = "NetSentry's settings" } } else { @{ Good = $false; Text = 'The settings (config.yaml) are missing' } }
    if ($r.Vault -and $r.VaultKey) { @{ Good = $true; Text = 'Your saved passwords and tokens, with the key that opens them' } }
    elseif ($r.Vault) { @{ Good = $false; Text = 'Your saved passwords and tokens, but not the key that opens them' } }
    else { @{ Good = $false; Text = 'The saved passwords and tokens are missing' } }
    if ($r.Plugins.Count) { @{ Good = $true; Text = "What NetSentry remembers: device names, lists, history ($($r.Plugins.Count) parts)" } }
    foreach ($other in $r.Also) {
        if ($other.Whole) { @{ Good = $true; Text = "The backup of another program: $($other.Name), $(Format-ObSize $other.Size)" } }
        else { @{ Good = $false; Text = "The backup of another program is damaged: $($other.Name)" } }
    }
}

# ================================= unpacking ==================================

# A name Windows accepts. Linux allows more signs than Windows.
function Get-ObSafeName([string]$part) {
    $safe = [regex]::Replace($part, '[<>:"|?*\\\x00-\x1f]', '_') -replace '[. ]+\z', '_'
    if ($safe -match '\A(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|\z)') { $safe = "_$safe" }
    return $safe
}

# Unpacks $box.Plain into a new folder below $parent: @{ Folder; Renamed; Problem }. Only
# this account gets rights on the folder, before anything is in it. If anything goes wrong,
# the folder is removed again.
function Expand-ObCopy($box, [string]$parent) {
    $no = { param($why) @{ Folder = ''; Renamed = 0; Problem = $why } }
    foreach ($cloud in $env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial) {
        if ($cloud -and "$($parent.TrimEnd('\'))\".StartsWith("$($cloud.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase)) {
            return (& $no 'OneDrive would copy that folder to the internet, with your passwords in it. Choose another one.')
        }
    }
    $free = [long]::MaxValue
    try { $free = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($parent))).AvailableFreeSpace } catch { }
    if ($free -lt $box.Report.Bytes + $box.Plain.Length + 50MB) { return (& $no 'There is not enough room on that disk.') }
    $day = $(if ($box.Report.Made) { $box.Report.Made.ToString('yyyy-MM-dd HHmm', $ObInv) } else { 'without date' })
    $folder = Join-Path $parent "NetSentry backup $day"
    for ($i = 2; (Test-Path -LiteralPath $folder); $i++) { $folder = Join-Path $parent "NetSentry backup $day ($i)" }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $count = @{ Renamed = 0 }
    $made = $false
    try {
        $rights = New-Object Security.AccessControl.DirectorySecurity
        $rights.SetAccessRuleProtection($true, $false)
        $rights.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        [void][IO.Directory]::CreateDirectory($folder, $rights)
        $made = $true
        $private = $false
        try {
            $acl = [IO.Directory]::GetAccessControl($folder, 'Access')
            $who = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
            $private = $acl.AreAccessRulesProtected -and $who.Count -eq 1 -and $who[0] -eq $me.Value
        } catch { }
        if (-not $private) { throw 'That disk cannot keep a folder private. Choose one on this PC''s own disk.' }
        $whole = New-Object IO.FileStream((Join-Path $folder 'netsentry-backup.tar.gz'), [IO.FileMode]::CreateNew)
        try { $box.Plain.Position = 0; $box.Plain.CopyTo($whole) } finally { $whole.Dispose() }
        $box.Plain.Position = 0
        Read-ObArchive $box.Plain {
            param($name, $size, $time, $content)
            $parts = @(Split-ObName $name)
            $safe = @($parts | ForEach-Object { Get-ObSafeName $_ })
            $to = $folder
            foreach ($part in $safe) { $to = Join-Path $to $part }
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $to))
            $plainTo = $to
            for ($i = 2; [IO.File]::Exists($to); $i++) { $to = "$plainTo ($i)" }      # Linux tells a from A
            if ($to -cne $plainTo -or ($safe -join '/') -cne $name) { $count.Renamed++ }
            $out = New-Object IO.FileStream($to, [IO.FileMode]::CreateNew)
            try { $content.CopyTo($out) } finally { $out.Dispose() }
            if ($time -gt 0) { [IO.File]::SetLastWriteTimeUtc($to, $ObEpoch.AddSeconds($time)) }
        }
    } catch {
        $why = $_.Exception.GetBaseException().Message
        if ($made) {
            try { [IO.Directory]::Delete($folder, $true) } catch { $why += " Delete this folder yourself, it holds passwords: $folder" }
        }
        return (& $no $why)
    }
    return @{ Folder = $folder; Renamed = $count.Renamed; Problem = '' }
}

# ============================ the copies on this PC ===========================

# What an administrator's PowerShell runs to copy the newest one to $to. The folder is
# closed to everyone else, and it should stay so.
function Get-ObFetchCommand([string]$from, [string]$to) {
    $q = { param($s) "'" + ($s -replace "'", "''") + "'" }
    return "`$ErrorActionPreference = 'Stop'; try { `$f = @([IO.Directory]::GetFiles($(& $q $from), 'netsentry-*.age') | Sort-Object)[-1]; " +
           "if (-not `$f) { exit 2 }; `$t = Join-Path $(& $q $to) ([IO.Path]::GetFileName(`$f)); if (-not [IO.File]::Exists(`$t)) { [IO.File]::Copy(`$f, `$t, `$false) } } catch { exit 3 }"
}

# The path of the copy, or '' when there is none or Windows' question was answered with No.
function Get-ObFromThisPc([string]$to) {
    $code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((Get-ObFetchCommand $ObOnThisPc $to)))
    $shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    try { $p = Start-Process -FilePath $shell -ArgumentList "-NoProfile -NonInteractive -EncodedCommand $code" -Verb RunAs -WindowStyle Hidden -Wait -PassThru } catch { return '' }
    if ($p.ExitCode -ne 0) { return '' }
    return [string](@([IO.Directory]::GetFiles($to, 'netsentry-*.age') | Sort-Object)[-1])
}

# ================================= the window =================================

function New-ObWindow {
    $ui = New-WnWindow $ObTitle @"
<StackPanel x:Name="PageChoose">
  <TextBlock Style="{StaticResource Title}" Text="Open a backup of NetSentry"/>
  <TextBlock Style="{StaticResource Body}" Margin="0,6,0,20" Text="First it is only checked. That leaves nothing on this PC."/>
  <TextBlock Style="{StaticResource Label}" Text="The encrypted file (netsentry-....age)"/>
  <DockPanel>
    <Button x:Name="Choose" Style="{StaticResource Second}" DockPanel.Dock="Right" Content="Choose" Width="92" Height="42" Margin="10,0,0,0"/>
    <TextBox x:Name="File" IsReadOnly="True" Tag="No file yet" AutomationProperties.Name="Backup file"/>
  </DockPanel>
  <Button x:Name="Fetch" Style="{StaticResource Link}" Content="Get the newest copy from this PC" HorizontalAlignment="Left" Margin="0,8,0,0" Visibility="Collapsed"/>
  <TextBlock Style="{StaticResource Label}" Margin="0,16,0,6" Text="The key from KeePassXC (NetSentry backup key)"/>
  <PasswordBox x:Name="Key" AutomationProperties.Name="Key"/>
  <TextBlock x:Name="Text" Style="{StaticResource Body}" Foreground="{StaticResource Warn}" Margin="0,10,0,0" Visibility="Collapsed" AutomationProperties.LiveSetting="Assertive"/>
  <Button x:Name="Check" Style="{StaticResource Main}" Content="Check it" IsDefault="True" Margin="0,20,0,0"/>
</StackPanel>
<StackPanel x:Name="PageBusy" Visibility="Collapsed">
  <TextBlock x:Name="Busy" Style="{StaticResource Title}"/>
  <TextBlock Style="{StaticResource Body}" Margin="0,8,0,22" Text="This can take a minute."/>
  <ProgressBar Style="{StaticResource Wait}" Margin="0,0,0,10"/>
</StackPanel>
<StackPanel x:Name="PageResult" Visibility="Collapsed">
  <TextBlock x:Name="Verdict" Style="{StaticResource Title}"/>
  <TextBlock x:Name="Made" Style="{StaticResource Body}" Margin="0,6,0,18"/>
  <StackPanel x:Name="Lines"/>
  <TextBlock x:Name="ResultText" Style="{StaticResource Body}" Foreground="{StaticResource Warn}" Margin="0,4,0,0" Visibility="Collapsed" AutomationProperties.LiveSetting="Assertive"/>
  <TextBlock Style="{StaticResource Body}" FontSize="13" Margin="0,8,0,20" Text="Nothing was written to this PC. Unpack it only if you need the files: your passwords can then be read in them."/>
  <Button x:Name="Finish" Style="{StaticResource Main}" Content="Done"/>
  <Button x:Name="Unpack" Style="{StaticResource Second}" Content="Unpack it into a folder" Margin="0,10,0,0"/>
</StackPanel>
<StackPanel x:Name="PageUnpacked" Visibility="Collapsed">
  $(Get-WnSign 'Green')
  <TextBlock Style="{StaticResource Title}" Text="Unpacked"/>
  <TextBlock x:Name="Where" Style="{StaticResource Body}" Foreground="{StaticResource Text}" Margin="0,10,0,12"/>
  <TextBlock Style="{StaticResource Body}" Margin="0,0,0,10" Text="Only your account can open this folder. For a new machine, take netsentry-backup.tar.gz: it is the whole backup in one file. The steps are in docs/RESTORE.md."/>
  <TextBlock x:Name="Renamed" Style="{StaticResource Body}" Margin="0,0,0,10" Visibility="Collapsed"/>
  <TextBlock Style="{StaticResource Body}" Foreground="{StaticResource Warn}" Margin="0,0,0,22" Text="Your passwords are in there. Delete the folder when you are done, and empty the Recycle Bin."/>
  <Button x:Name="OpenFolder" Style="{StaticResource Main}" Content="Open the folder"/>
  <Button x:Name="FinishUnpacked" Style="{StaticResource Second}" Content="Done" Margin="0,10,0,0"/>
</StackPanel>
"@
    $ui.Box = @{ Key = $null; Plain = $null; Report = $null }
    Set-WnVisible $ui.Fetch ([IO.Directory]::Exists($ObOnThisPc))
    return $ui
}

function Show-ObText($element, [string]$text) { $element.Text = $text; Set-WnVisible $element ([bool]$text) }

function Show-ObResult($ui) {
    $r = $ui.Box.Report
    $lines = @(Get-ObLines $r)
    $ui.Lines.Children.Clear()
    foreach ($line in $lines) {
        $point = New-Object Windows.Controls.TextBlock
        $point.Style = $ui.Form.FindResource('Body')
        $point.Foreground = $ui.Form.FindResource($(if ($line.Good) { 'Text' } else { 'Warn' }))
        $point.Margin = New-Object Windows.Thickness 0, 0, 0, 8
        $point.Text = "$([char]$(if ($line.Good) { 0x2713 } else { 0x0021 }))  $($line.Text)"
        [void]$ui.Lines.Children.Add($point)
    }
    $ui.Verdict.Text = $(if (@($lines | Where-Object { -not $_.Good }).Count) { 'It opens, but something is missing' } else { 'This backup is good' })
    $when = $(if ($r.Made) { "Made on $($r.Made.ToString('dddd d MMMM yyyy, HH:mm', $ObInv)). " } else { '' })
    $ui.Made.Text = "$when$($r.Files) files, $(Format-ObSize $r.Bytes), all read to the end."
    Show-ObText $ui.ResultText ''
    Show-WnPage $ui 'PageResult'
}

function Invoke-ObCheck($ui, [string]$age) {
    $ui.Box.Key = $ui.Key.Password.Trim()
    $ui.Busy.Text = 'Opening and checking...'
    $ui.MayClose = $false
    Show-WnPage $ui 'PageBusy'
    try {
        $problem = Open-ObCopy $age $ui.File.Text $ui.Box { Update-WnWindow $ui }
        if (-not $problem) { $problem = Test-ObArchive $ui.Box }
    } catch { $problem = "It did not work ($($_.Exception.GetBaseException().GetType().Name))." }
    finally { $ui.Box.Key = $null; $ui.MayClose = $true }
    if ($problem) {                                          # the key stays in its field for another try
        $ui.Box.Plain = $null
        Show-ObText $ui.Text $problem
        Show-WnPage $ui 'PageChoose'
        return
    }
    $ui.Key.Clear()
    Show-ObResult $ui
}

function Invoke-ObUnpack($ui, [string]$parent) {
    $ui.Busy.Text = 'Unpacking...'
    $ui.MayClose = $false
    Show-WnPage $ui 'PageBusy'
    try { $done = Expand-ObCopy $ui.Box $parent } finally { $ui.MayClose = $true }
    if ($done.Problem) {
        Show-ObText $ui.ResultText "Not unpacked, nothing was left behind. $($done.Problem)"
        Show-WnPage $ui 'PageResult'
        return
    }
    $ui.Folder = $done.Folder
    $ui.Where.Text = $done.Folder
    Show-ObText $ui.Renamed $(if ($done.Renamed) { "$($done.Renamed) files have another name here, because Windows does not allow theirs. In netsentry-backup.tar.gz they are right." } else { '' })
    Show-WnPage $ui 'PageUnpacked'
}

if ($ObLoad -eq $true) { return }                            # the tests

$age = Find-KyProgram 'age.exe'
if (-not $age) { Show-WnMessage $ObTitle 'Warn' 'The age program is missing' $KyGet; return }
Add-Type -AssemblyName System.Windows.Forms
$Ui = New-ObWindow
if ($Path -and [IO.File]::Exists($Path)) { $Ui.File.Text = $Path; [void]$Ui.Key.Focus() }
$Ui.Choose.Add_Click({
    $pick = New-Object Microsoft.Win32.OpenFileDialog
    $pick.Title = 'Choose the encrypted backup'; $pick.Filter = 'Encrypted backups (*.age)|*.age|All files|*.*'
    if ($pick.ShowDialog($Ui.Form)) { $Ui.File.Text = $pick.FileName; Show-ObText $Ui.Text ''; [void]$Ui.Key.Focus() }
})
$Ui.Fetch.Add_Click({
    $found = Get-ObFromThisPc (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads')
    if ($found) { $Ui.File.Text = $found; Show-ObText $Ui.Text ''; [void]$Ui.Key.Focus() }
    else { Show-ObText $Ui.Text 'No copy was fetched: there is none, or Windows was not allowed to look.' }
})
$Ui.Check.Add_Click({ Invoke-ObCheck $Ui $age })
$Ui.Unpack.Add_Click({
    $pick = New-Object Windows.Forms.FolderBrowserDialog
    $pick.Description = 'A new folder is made in the one you choose. Not one that is copied to a cloud.'
    $pick.SelectedPath = [Environment]::GetFolderPath('UserProfile')
    if ("$($pick.ShowDialog())" -eq 'OK') { Invoke-ObUnpack $Ui $pick.SelectedPath }
})
$Ui.OpenFolder.Add_Click({ [void][Diagnostics.Process]::Start((Join-Path $env:windir 'explorer.exe'), "`"$($Ui.Folder)`"") })
foreach ($b in $Ui.Finish, $Ui.FinishUnpacked) { $b.Add_Click({ $Ui.Form.Close() }) }
$Ui.Form.Add_Closed({ $Ui.Key.Clear(); $Ui.Box.Key = $null; $Ui.Box.Plain = $null })
[void]$Ui.Form.ShowDialog()

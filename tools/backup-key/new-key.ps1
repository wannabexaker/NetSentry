# Makes the key that opens NetSentry's encrypted backup copies.
#
# Right-click it and choose "Run with PowerShell". Three steps: copy the private key into
# KeePassXC, paste it back to prove that it is there, get the public key for NetSentry.
# The private key is made in memory by age-keygen. It is never written to a file, printed
# or logged, and it is shown only when you click "Show the key". Keep this file ASCII-only.

$ErrorActionPreference = 'Stop'

$NkLoad = Get-Variable -Name NewKeyLoadOnly -ValueOnly -ErrorAction SilentlyContinue
. (Join-Path $PSScriptRoot 'age.ps1')
if (-not $KyWindow) {
    [void](New-Object -ComObject WScript.Shell).Popup('window.ps1 was not found. Keep the folders tools/backup-key and tools/common next to each other.', 0, 'NetSentry', 48)
    return
}
. $KyWindow

$NkTitle = 'NetSentry - backup key'
$NkSeconds = 60                         # how long the key may stay in the clipboard

# A new key in $box.Key and $box.Public. Returns '' or what went wrong. NetSentry's host
# has an age that only knows the classic kind (age1 and 58 more characters); newer versions
# of age-keygen make another kind unless told not to, older ones do not know that option.
function New-NkKey([string]$keygen, $box) {
    foreach ($arguments in '-pq=false', '') {
        $made = @{}
        $code = Invoke-KyAge $keygen $arguments $made
        $m = [regex]::Match((Get-KyText $made), '(?m)^(AGE-SECRET-KEY-\S+)\s*$')
        $made.Out.SetLength(0)
        if ($code -eq 0 -and $m.Success) {
            $box.Key = $m.Groups[1].Value
            if (Read-KyPublic $keygen $box) { return '' }
            $box.Key = $null
            return 'age-keygen made another kind of key than NetSentry can use. Install a current version of age, then try again.'
        }
    }
    return 'age-keygen did not make a key. Install a current version of age, then try again.'
}

# ================================ the clipboard ===============================

# The key as text, marked so that Windows keeps it out of the clipboard history and off
# your other devices.
function New-NkClip($box) {
    $clip = New-Object Windows.DataObject
    $clip.SetData([Windows.DataFormats]::UnicodeText, $box.Key)
    foreach ($mark in 'ExcludeClipboardContentFromMonitorProcessing', 'CanIncludeInClipboardHistory', 'CanUploadToCloudClipboard') {
        $clip.SetData($mark, (New-Object IO.MemoryStream (,(New-Object byte[] 4))))
    }
    return $clip
}

# Not handed over for good ($false): if this program ends in any way, the key is gone too.
function Set-NkClip($box) {
    for ($i = 0; $i -lt 10; $i++) {
        try { [Windows.Clipboard]::SetDataObject((New-NkClip $box), $false); return $true } catch { Start-Sleep -Milliseconds 50 }
    }
    return $false
}

# Empties the clipboard if the key is still in it. Anything else in there stays.
function Clear-NkClip($box) {
    if (-not $box.Key) { return $true }
    for ($i = 0; $i -lt 10; $i++) {
        try {
            if ([Windows.Clipboard]::ContainsText() -and [Windows.Clipboard]::GetText().Trim() -ceq $box.Key) { [Windows.Clipboard]::Clear() }
            return $true
        } catch { Start-Sleep -Milliseconds 50 }             # another program has it open
    }
    return $false
}

# ================================= the window =================================

function New-NkWindow {
    $ui = New-WnWindow $NkTitle @"
<StackPanel x:Name="PageSave">
  <TextBlock Style="{StaticResource Label}" Text="Step 1 of 3"/>
  <TextBlock Style="{StaticResource Title}" Text="Save the key in KeePassXC"/>
  <TextBlock Style="{StaticResource Body}" Margin="0,6,0,18" Text="Only this key opens the encrypted copies of NetSentry's backup. If it is lost, nobody can open them."/>
  <Border Background="{StaticResource Field}" CornerRadius="10" Padding="16,13" Margin="0,0,0,18">
    <TextBlock FontSize="14" Foreground="{StaticResource Text}" TextWrapping="Wrap" LineHeight="23"><Run Text="1. Click Copy the key."/><LineBreak/><Run Text="2. In KeePassXC add an entry: "/><Run Text="NetSentry backup key" Foreground="{StaticResource Green}"/><LineBreak/><Run Text="3. Paste into its Password field, click OK and save."/></TextBlock>
  </Border>
  <Button x:Name="Copy" Style="{StaticResource Main}" Content="Copy the key"/>
  <TextBlock x:Name="CopyText" Style="{StaticResource Body}" FontSize="13" Margin="0,10,0,0" Visibility="Collapsed" AutomationProperties.LiveSetting="Polite"/>
  <TextBox x:Name="Shown" IsReadOnly="True" Height="62" TextWrapping="Wrap" FontSize="13" FontFamily="Cascadia Mono, Consolas" Margin="0,12,0,0" Visibility="Collapsed" IsUndoEnabled="False" AutomationProperties.Name="Private key"/>
  <Button x:Name="Saved" Style="{StaticResource Second}" Content="I saved it" Margin="0,12,0,0" IsEnabled="False"/>
  <Button x:Name="Show" Style="{StaticResource Link}" Content="Show the key" HorizontalAlignment="Center" Margin="0,12,0,-8"/>
</StackPanel>
<StackPanel x:Name="PagePaste" Visibility="Collapsed">
  <TextBlock Style="{StaticResource Label}" Text="Step 2 of 3"/>
  <TextBlock Style="{StaticResource Title}" Text="Paste it back from KeePassXC"/>
  <TextBlock Style="{StaticResource Body}" Margin="0,6,0,18" Text="This proves that it is really saved. It is no longer in the clipboard: copy the password of the new entry in KeePassXC, then paste it here."/>
  <PasswordBox x:Name="Pasted" AutomationProperties.Name="The key from KeePassXC"/>
  <TextBlock x:Name="PasteText" Style="{StaticResource Body}" Foreground="{StaticResource Warn}" Margin="0,10,0,0" Visibility="Collapsed" AutomationProperties.LiveSetting="Assertive"/>
  <Button x:Name="Check" Style="{StaticResource Main}" Content="Check" IsDefault="True" Margin="0,18,0,0"/>
  <Button x:Name="Back" Style="{StaticResource Second}" Content="Back" Margin="0,10,0,0"/>
</StackPanel>
<StackPanel x:Name="PageDone" Visibility="Collapsed">
  <TextBlock Style="{StaticResource Label}" Text="Step 3 of 3"/>
  <TextBlock Style="{StaticResource Title}" Text="Give NetSentry the public key"/>
  <TextBlock Style="{StaticResource Body}" Margin="0,6,0,18" Text="The private key is safe in KeePassXC. This is the public one. It can only lock copies, not open them, so you may share it."/>
  <TextBox x:Name="Public" IsReadOnly="True" Height="62" TextWrapping="Wrap" FontSize="13" FontFamily="Cascadia Mono, Consolas" AutomationProperties.Name="Public key"/>
  <Button x:Name="CopyPublic" Style="{StaticResource Main}" Content="Copy the public key" Margin="0,14,0,0"/>
  <TextBlock Style="{StaticResource Body}" FontSize="13" Margin="0,16,0,18" Text="It goes into NetSentry's config.yaml: self_backup, away, recipient. Keep a copy of your KeePassXC file on another device too."/>
  <Button x:Name="Done" Style="{StaticResource Second}" Content="Done"/>
</StackPanel>
"@
    $ui.Box = @{ Key = $null; Public = '' }
    $ui.Proved = $false
    $ui.Timer = New-Object Windows.Threading.DispatcherTimer
    $ui.Timer.Interval = [TimeSpan]::FromSeconds($NkSeconds)
    return $ui
}

function Set-NkText($element, [string]$text) { $element.Text = $text; Set-WnVisible $element ([bool]$text) }

function Invoke-NkCopy($ui) {
    $ui.Timer.Stop()
    if (-not (Set-NkClip $ui.Box)) { Set-NkText $ui.CopyText 'Another program is using the clipboard. Try again.'; return }
    $ui.Timer.Start()
    $ui.Saved.IsEnabled = $true
    Set-NkText $ui.CopyText 'Copied. It leaves the clipboard after a minute.'
}

function Invoke-NkExpire($ui) {
    $ui.Timer.Stop()
    if (Clear-NkClip $ui.Box) { if ($ui.CopyText.Text) { Set-NkText $ui.CopyText 'The key has left the clipboard. Copy it again if you need to.' } }
    else { $ui.Timer.Start() }
}

function Invoke-NkShow($ui) {
    $show = -not $ui.Shown.Text
    $ui.Shown.Text = $(if ($show) { $ui.Box.Key } else { '' })
    Set-WnVisible $ui.Shown $show
    $ui.Show.Content = $(if ($show) { 'Hide the key' } else { 'Show the key' })
    if ($show) { $ui.Saved.IsEnabled = $true }
}

# The key leaves this window and the clipboard, so what is pasted can only come from KeePassXC.
function Invoke-NkSaved($ui) {
    if ($ui.Shown.Text) { Invoke-NkShow $ui }
    if (-not (Clear-NkClip $ui.Box)) { Set-NkText $ui.CopyText 'Another program is using the clipboard. Try again.'; return }
    $ui.Timer.Stop()
    Set-NkText $ui.CopyText ''
    Set-NkText $ui.PasteText ''
    Show-WnPage $ui 'PagePaste'
    [void]$ui.Pasted.Focus()
}

function Invoke-NkCheck($ui) {
    $same = $ui.Pasted.Password.Trim() -ceq $ui.Box.Key
    $empty = -not $ui.Pasted.Password
    $ui.Pasted.Clear()
    if (-not $same) {
        Set-NkText $ui.PasteText $(if ($empty) { 'Paste the key first.' } else { 'That is not the key. Check the entry in KeePassXC, or go back and copy the key again.' })
        [void]$ui.Pasted.Focus()
        return
    }
    [void](Clear-NkClip $ui.Box)
    $ui.Box.Key = $null
    $ui.Proved = $true
    $ui.Public.Text = $ui.Box.Public
    Show-WnPage $ui 'PageDone'
    [void]$ui.CopyPublic.Focus()
}

function Invoke-NkClosed($ui) {
    $ui.Timer.Stop()
    [void](Clear-NkClip $ui.Box)
    $ui.Box.Key = $null; $ui.Shown.Text = ''; $ui.Pasted.Clear()
}

if ($NkLoad -eq $true) { return }                            # the tests

$keygen = Find-KyProgram 'age-keygen.exe'
if (-not $keygen) { Show-WnMessage $NkTitle 'Warn' 'The age program is missing' $KyGet; return }
$Ui = New-NkWindow
$problem = New-NkKey $keygen $Ui.Box
if ($problem) { Show-WnMessage $NkTitle 'Warn' 'No key was made' $problem; return }
$Ui.Copy.Add_Click({ Invoke-NkCopy $Ui })
$Ui.Show.Add_Click({ Invoke-NkShow $Ui })
$Ui.Saved.Add_Click({ Invoke-NkSaved $Ui })
$Ui.Check.Add_Click({ Invoke-NkCheck $Ui })
$Ui.Back.Add_Click({ $Ui.Pasted.Clear(); Show-WnPage $Ui 'PageSave' })
$Ui.CopyPublic.Add_Click({ try { [Windows.Clipboard]::SetDataObject($Ui.Box.Public, $true); $Ui.CopyPublic.Content = 'Copied' } catch { $Ui.CopyPublic.Content = 'Not copied. Try again' } })
$Ui.Done.Add_Click({ $Ui.Form.Close() })
$Ui.Timer.Add_Tick({ Invoke-NkExpire $Ui })
$Ui.Form.Add_Closed({ Invoke-NkClosed $Ui })
[void]$Ui.Form.ShowDialog()
if ($Ui.Proved) { Write-Host "Done. The public key for NetSentry's config.yaml:`r`n$($Ui.Box.Public)" }
else { Write-Host 'Cancelled. That key was thrown away: delete its entry in KeePassXC if you made one.' }

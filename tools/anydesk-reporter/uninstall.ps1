# Removes the AnyDesk reporter from this account: the task, the token and the files.
# Right-click it and choose "Run with PowerShell". AnyDesk itself is not touched.
# It works from the installed folder and from tools/anydesk-reporter. Keep it ASCII-only.

$ErrorActionPreference = 'Stop'

$UnLoad = Get-Variable -Name UninstallerLoadOnly -ValueOnly -ErrorAction SilentlyContinue
$ReporterLoadOnly = 'common'
. (Join-Path $PSScriptRoot 'reporter.ps1')
$RpFolder = $RpInstalled

# What was done, in plain words.
function Invoke-Uninstall {
    $there = (Test-Path -LiteralPath $RpFolder) -or (Get-RpTask)
    if (-not $there) { return 'The AnyDesk reporter is not installed in this account. Nothing was changed.' }
    $left = Remove-RpAll
    if ($left.Count) { return "NOT everything could be removed. Still there: $($left -join ', ').`r`nRestart Windows and run uninstall.ps1 again." }
    return "The AnyDesk reporter was removed: its task, its token and its files. AnyDesk itself was not touched.`r`n`r`n" +
           'NetSentry still lists this PC. Remove it there too: in Telegram /integrations, tap AnyDesk on this PC, Connection, Remove.'
}

if ($UnLoad -eq $true) { return }                            # the tests

$window = Join-Path $PSScriptRoot 'window.ps1'               # installed; else from the repository
if (-not (Test-Path -LiteralPath $window -PathType Leaf)) { $window = Join-Path $PSScriptRoot '..\common\window.ps1' }
. $window
$title = 'NetSentry - AnyDesk reporter'
$Ui = New-WnWindow $title @"
<StackPanel x:Name="PageAsk">
  <TextBlock Style="{StaticResource Title}" Text="Stop watching AnyDesk here?"/>
  <TextBlock Style="{StaticResource Body}" Margin="0,10,0,24" Text="NetSentry will no longer know if someone is connected to this PC. AnyDesk itself is not touched."/>
  <Button x:Name="Keep" Style="{StaticResource Main}" Content="Keep it" IsDefault="True" IsCancel="True"/>
  <Button x:Name="Remove" Style="{StaticResource Second}" Content="Remove it from this PC" Margin="0,10,0,0"/>
</StackPanel>
<StackPanel x:Name="PageBusy" Visibility="Collapsed">
  <TextBlock Style="{StaticResource Title}" Text="Removing..." Margin="0,0,0,22"/>
  <ProgressBar Style="{StaticResource Wait}" Margin="0,0,0,10"/>
</StackPanel>
<StackPanel x:Name="PageSaid" Visibility="Collapsed">
  <TextBlock x:Name="Said" Style="{StaticResource Body}" Foreground="{StaticResource Text}" Margin="0,0,0,24"/>
  <Button x:Name="Close" Style="{StaticResource Second}" Content="Close"/>
</StackPanel>
"@
$UnSaid = 'Cancelled. Nothing was changed.'
$Ui.Remove.Add_Click({
    $Ui.MayClose = $false
    Show-WnPage $Ui 'PageBusy'
    try { $script:UnSaid = Invoke-Uninstall } catch { $script:UnSaid = "It did not finish: $($_.Exception.Message)" }
    $Ui.MayClose = $true
    $Ui.Said.Text = $script:UnSaid
    Show-WnPage $Ui 'PageSaid'
})
foreach ($b in $Ui.Keep, $Ui.Close) { $b.Add_Click({ $Ui.Form.Close() }) }
[void]$Ui.Form.ShowDialog()
Write-Host $UnSaid

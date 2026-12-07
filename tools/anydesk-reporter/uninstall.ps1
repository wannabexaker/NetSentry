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

Add-Type -AssemblyName System.Windows.Forms
$title = 'NetSentry: AnyDesk reporter'
$sure = [Windows.Forms.MessageBox]::Show('Remove the AnyDesk reporter from this PC? NetSentry then no longer knows if someone is connected here through AnyDesk.', $title, 'OKCancel')
if ("$sure" -ne 'OK') { Write-Host 'Cancelled. Nothing was changed.'; return }
try { $said = Invoke-Uninstall } catch { $said = "It did not finish: $($_.Exception.Message)" }
Write-Host $said
[void][Windows.Forms.MessageBox]::Show($said, $title)

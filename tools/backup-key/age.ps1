# What new-key.ps1 and open-backup.ps1 share: finding the age programs and talking to them.
#
# The private key is only ever in memory and in the pipe to age's standard input: not in a
# file, on a command line, in the output or in a log. It is kept in a table and handed
# around inside it, because Windows can be set up to log the arguments of commands.
# Windows PowerShell 5.1. Keep this file ASCII-only.

$KyWindow = @((Join-Path $PSScriptRoot 'window.ps1'), (Join-Path $PSScriptRoot '..\common\window.ps1')) |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
$KySecretRe = [regex]'\AAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\z'
$KyPublicRe = [regex]'\Aage1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\z'
$KyGet = "Install it once, then start this again:`r`n`r`nwinget install FiloSottile.age`r`n`r`n" +
         'Or get the Windows file from github.com/FiloSottile/age (Releases) and put age.exe and age-keygen.exe next to this script.'

# Next to this script, on the PATH, or where winget puts it (a window that was open before
# the installation does not have that on its PATH). Null when it is nowhere.
function Find-KyProgram([string]$name) {
    $here = Join-Path $PSScriptRoot $name
    if (Test-Path -LiteralPath $here -PathType Leaf) { return $here }
    $found = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return $found.Path }
    foreach ($root in (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'), (Join-Path $env:ProgramFiles 'WinGet\Packages')) {
        foreach ($package in @(Get-ChildItem -LiteralPath $root -Directory -Filter 'FiloSottile.age_*' -ErrorAction SilentlyContinue)) {
            $path = Join-Path $package.FullName "age\$name"
            if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
        }
    }
    return $null
}

# Runs one of the programs. $arguments never holds a key. $box.Key, when there is one, goes
# to its standard input. $box.Out (a MemoryStream) gets what it answers, $box.Err its
# messages. Returns the exit code. $pump runs while it works, to keep a window alive.
function Invoke-KyAge([string]$exe, [string]$arguments, $box, [scriptblock]$pump) {
    # A console set to UTF-8 would put a byte-order mark in front of the key.
    try { [Console]::InputEncoding = New-Object Text.UTF8Encoding $false } catch { }
    $start = New-Object Diagnostics.ProcessStartInfo $exe, $arguments
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    $box.Out = New-Object IO.MemoryStream
    $process = [Diagnostics.Process]::Start($start)
    try {
        $messages = $process.StandardError.ReadToEndAsync()
        $answer = $process.StandardOutput.BaseStream.CopyToAsync($box.Out)
        $in = $process.StandardInput.BaseStream
        try {
            if ($box.Key) {
                $bytes = [Text.Encoding]::ASCII.GetBytes($box.Key + "`n")
                try { $in.Write($bytes, 0, $bytes.Length); $in.Flush() } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
            }
        } catch [IO.IOException] { }                         # it ended already: its exit code says why
        finally { try { $in.Close() } catch { } }
        while (-not $answer.Wait(50)) { if ($pump) { & $pump } }
        $process.WaitForExit()
        $box.Err = $messages.Result
        return $process.ExitCode
    } finally {
        if (-not $process.HasExited) { try { $process.Kill() } catch { } }
        $process.Dispose()
    }
}

function Get-KyText($box) { return [Text.Encoding]::ASCII.GetString($box.Out.ToArray()) }

# Puts the public key of $box.Key into $box.Public. False when it is not a usable key.
function Read-KyPublic([string]$keygen, $box) {
    $box.Public = ''
    if (-not $KySecretRe.IsMatch([string]$box.Key)) { return $false }
    $ask = @{ Key = $box.Key }
    if ((Invoke-KyAge $keygen '-y' $ask) -ne 0) { return $false }
    $public = (Get-KyText $ask).Trim()
    if (-not $KyPublicRe.IsMatch($public)) { return $false }
    $box.Public = $public
    return $true
}

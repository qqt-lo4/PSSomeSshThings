<#
    Tests of the SSH-1 support of PSSomeSshThings against Start-Ssh1TestServer.ps1, which this script
    starts on 127.0.0.1 (Windows PowerShell, hidden window) and stops at the end.

    When PuTTY's plink.exe is found (PATH or Program Files), the PuTTY fingerprint of the host key is
    also compared with the one plink shows. The key-only test uses .\keys (New-SshTestKeys.ps1) and
    is skipped without it.
#>
Param([int]$Port = 2223)
$ErrorActionPreference = "Stop"
$WarningPreference = "SilentlyContinue"
Import-Module (Join-Path $PSScriptRoot "..\PSSomeSshThings.psd1") -Force
$sWorkFolder = Join-Path $PSScriptRoot "work"
$null = New-Item -ItemType Directory $sWorkFolder -Force
$sKnown = Join-Path $sWorkFolder "ssh1_known_hosts"
if (Test-Path $sKnown) { Remove-Item $sKnown }

# Test server
$oServer = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $PSScriptRoot 'Start-Ssh1TestServer.ps1')`" -Port $Port" -WindowStyle Hidden -PassThru
$oReady = [Diagnostics.Stopwatch]::StartNew()
while ($true) {
    try { $oProbe = New-Object Net.Sockets.TcpClient "127.0.0.1", $Port; $oProbe.Close(); break }
    catch { if ($oReady.Elapsed.TotalSeconds -gt 60 -or $oServer.HasExited) { throw "The SSH-1 test server did not start." }; Start-Sleep -Milliseconds 500 }
}
# Expected PuTTY fingerprint: MD5 of the modulus then the exponent of the host key
$oXml = [xml][IO.File]::ReadAllText((Join-Path $sWorkFolder "ssh1_hostkey_1024.xml"))
$aRaw = [Convert]::FromBase64String($oXml.RSAKeyValue.Modulus) + [Convert]::FromBase64String($oXml.RSAKeyValue.Exponent)
$sPuttyFingerprint = (([Security.Cryptography.MD5]::Create().ComputeHash([byte[]]$aRaw)) | ForEach-Object { $_.ToString("x2") }) -join ":"
$oCred = New-Object PSCredential ("tester", (ConvertTo-SecureString "test1pass" -AsPlainText -Force))
$hCommon = @{ ComputerName = "127.0.0.1"; Port = $Port; Credential = $oCred; KnownHostsPath = $sKnown; AllowSsh1 = $true; TimeoutSec = 20 }
try {
$script:iPass = 0; $script:iFail = 0
function Test-Case([string]$Name, [scriptblock]$Body) {
    $w = [Diagnostics.Stopwatch]::StartNew()
    try { $r = & $Body; if ($r -eq $true) { $script:iPass++; Write-Host ("PASS {0} ({1} ms)" -f $Name, $w.ElapsedMilliseconds) } else { $script:iFail++; Write-Host "FAIL $Name : $r" -ForegroundColor Red } }
    catch { $script:iFail++; Write-Host "FAIL $Name : $_" -ForegroundColor Red }
}

Test-Case "refused without -AllowSsh1" {
    $h = $hCommon.Clone(); $h.Remove("AllowSsh1")
    try { $null = New-SshSession @h; "connected!" } catch { if ("$_" -match "only SSH-1.*-AllowSsh1") { $true } else { "$_" } }
}
Test-Case "Get-SshHostKey -AllowSsh1" {
    $k = Get-SshHostKey 127.0.0.1 -Port $Port -AllowSsh1
    $script:oHostKey = $k
    if ($k.KeyType -eq "ssh-rsa" -and $k.Bits -eq 1024 -and $k.ServerVersion -like "SSH-1.5-*") { $true } else { $k | Out-String }
}
Test-Case "FingerprintSsh1 = PuTTY's fingerprint" {
    if ($script:oHostKey.FingerprintSsh1 -ne "MD5:$sPuttyFingerprint") { return $script:oHostKey.FingerprintSsh1 }
    $sPlink = @((Get-Command plink.exe -ErrorAction SilentlyContinue).Source, "$env:ProgramFiles\PuTTY\plink.exe") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if ($sPlink) {
        # plink refuses the unknown key in batch mode and shows its fingerprint
        # (through cmd: Windows PowerShell turns the error output of a program into an exception here)
        $sShown = (cmd /c "`"$sPlink`" -1 -batch -P $Port tester@127.0.0.1 exit 2>&1" | Out-String)
        if ($sShown -notmatch [regex]::Escape($sPuttyFingerprint)) { return "plink shows another fingerprint: $sShown" }
        Write-Host "     (checked with $sPlink)"
    }
    $true
}
Test-Case "pin with PuTTY formats ('1024 aa:..', 'aa:..', 'MD5:aa:..')" {
    foreach ($sPin in "1024 $sPuttyFingerprint", $sPuttyFingerprint.ToUpperInvariant(), "MD5:$sPuttyFingerprint") {
        $h = $hCommon.Clone(); $h.HostKeyFingerprint = $sPin
        $s = New-SshSession @h; Remove-SshSession $s
    }
    $h.HostKeyFingerprint = "1024 00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"
    try { $null = New-SshSession @h; "wrong pin accepted" } catch { if ("$_" -match "PuTTY SSH-1 fingerprint $([regex]::Escape($sPuttyFingerprint)).*does not match") { $true } else { "$_" } }
}
Test-Case "exec: output, stderr, exit status" {
    $s = New-SshSession @hCommon
    $r = Invoke-SshCommand $s "echo hello& echo oops 1>&2& exit /b 7"
    Remove-SshSession $s
    if ($r.Output.Trim() -eq "hello" -and $r.Error.Trim() -eq "oops" -and $r.ExitStatus -eq 7) { $true } else { $r | Format-List | Out-String }
}
Test-Case "known_hosts recorded, then accepted with Strict" {
    $h = $hCommon.Clone(); $h.HostKeyPolicy = "Strict"
    $s = New-SshSession @h
    $r = Invoke-SshCommand $s "echo ok" -OutputOnly
    Remove-SshSession $s
    if ((Get-Content $sKnown) -match "^\[127\.0\.0\.1\]:$Port ssh-rsa " -and $r -eq "ok") { $true } else { "$r / $(Get-Content $sKnown)" }
}
Test-Case "pinned fingerprint (SHA256 and MD5), wrong pin refused" {
    $h = $hCommon.Clone(); $h.HostKeyFingerprint = $script:oHostKey.Fingerprint
    $s = New-SshSession @h; Remove-SshSession $s
    $h.HostKeyFingerprint = $script:oHostKey.FingerprintMD5
    $s = New-SshSession @h; Remove-SshSession $s
    $h.HostKeyFingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    try { $null = New-SshSession @h; "wrong pin accepted" } catch { if ("$_" -match "does not match") { $true } else { "$_" } }
}
Test-Case "wrong password refused" {
    $h = $hCommon.Clone(); $h.Credential = New-Object PSCredential ("tester", (ConvertTo-SecureString "bad" -AsPlainText -Force))
    try { $null = New-SshSession @h; "accepted!" } catch { if ("$_" -match "Authentication failed") { $true } else { "$_" } }
}
$sKeyFile = Join-Path $PSScriptRoot "keys\ecdsa256"
if (-not (Test-Path $sKeyFile)) { Write-Host "SKIP key only refused with a clear message (no .\keys: run New-SshTestKeys.ps1)" } else { Test-Case "key only refused with a clear message" {
    $h = $hCommon.Clone(); $h.Remove("Credential"); $h.UserName = "tester"
    $h.KeyFile = $sKeyFile
    try { $null = New-SshSession @h; "accepted!" } catch { if ("$_" -match "only password") { $true } else { "$_" } }
} }
Test-Case "standard input" {
    $s = New-SshSession @hCommon
    $r = Invoke-SshCommand $s "findstr /n ^^" -StandardInput "alpha", "beta" -OutputOnly
    Remove-SshSession $s
    if (($r -join "|") -eq "1:alpha|2:beta") { $true } else { $r -join "|" }
}
Test-Case "second command on the same session: clear error" {
    $s = New-SshSession @hCommon
    $null = Invoke-SshCommand $s "echo 1"
    try { $null = Invoke-SshCommand $s "echo 2"; "second command ran" } catch { if ("$_" -match "single command") { $true } else { "$_" } }
    finally { Remove-SshSession $s }
}
Test-Case "large output (1 MB)" {
    $s = New-SshSession @hCommon
    $r = Invoke-SshCommand $s "powershell -NoProfile -Command `"[Console]::Out.Write('x' * 1048576)`"" -TimeoutSec 120
    Remove-SshSession $s
    if ($r.Output.Length -eq 1048576 -and $r.ExitStatus -eq 0) { $true } else { "length $($r.Output.Length) exit $($r.ExitStatus)" }
}
Test-Case "shell: prompt, enable, pager, exit" {
    $s = New-SshSession @hCommon
    $sh = New-SshShell $s -Prompt 'sw1[>#]\s*$'
    $ok1 = $sh.InitialOutput -match "PSTest switch"
    Send-ShellText $sh "enable"
    $null = Read-ShellText $sh -Expect 'Password:\s*$'
    Send-ShellText $sh "secret"
    $null = Read-ShellText $sh -Expect 'sw1#\s*$'
    $sh.Prompt = 'sw1#\s*$'
    $v = Invoke-ShellCommand $sh "show version"
    $c = Invoke-ShellCommand $sh "show clock"
    Send-ShellText $sh "exit"
    $null = Read-ShellText $sh -TimeoutSec 5 -IdleMs 1000
    $bClosed = -not $s.Connected
    Remove-SshSession $s
    $iLines = @($v -split "`n" | Where-Object { $_ -match "^version line \d+\s*$" }).Count
    if ($ok1 -and $iLines -eq 45 -and $v -notmatch "More" -and $c -match "UTC" -and $bClosed) { $true } else { "init=$ok1 lines=$iLines clock=$c closed=$bClosed`n$v" }
}
Test-Case "SFTP refused with a clear message" {
    $s = New-SshSession @hCommon
    try { $null = New-SftpSession $s; "sftp opened" } catch { if ("$_" -match "SFTP needs SSH-2") { $true } else { "$_" } }
    finally { Remove-SshSession $s }
}
$sWork = $sWorkFolder
Test-Case "SCP upload and download (200 KB)" {
    $sSrc = Join-Path $sWork "src.bin"; $sRemote = (Join-Path $sWork "remote.bin") -replace '\\', '/'; $sBack = Join-Path $sWork "back.bin"
    $a = New-Object byte[] 204800; (New-Object Random 5).NextBytes($a); [IO.File]::WriteAllBytes($sSrc, $a)
    Remove-Item $sRemote, $sBack -ErrorAction SilentlyContinue
    $s = New-SshSession @hCommon; Send-ScpItem $s $sSrc $sRemote; Remove-SshSession $s
    $s = New-SshSession @hCommon; Receive-ScpItem $s $sRemote $sBack; Remove-SshSession $s
    $h1 = (Get-FileHash $sSrc).Hash; $h2 = (Get-FileHash $sBack).Hash
    if ($h1 -eq $h2) { $true } else { "hash mismatch" }
}
Write-Host "`n$($script:iPass) passed, $($script:iFail) failed ($($PSVersionTable.PSVersion))"
} finally {
    Stop-Process -Id $oServer.Id -Force -ErrorAction SilentlyContinue
}

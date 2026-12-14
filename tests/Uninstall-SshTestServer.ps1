#Requires -RunAsAdministrator
<#
    Removes the test environment created by Install-SshTestServer.ps1 (run as administrator):
    sshd-legacy service, OpenSSH Server capability, test account and its profile, test files.
#>
$ErrorActionPreference = "Continue"
$sUser = "pssshtest"
$sSshData = Join-Path $env:ProgramData "ssh"

Stop-Service sshd-legacy -ErrorAction SilentlyContinue
& sc.exe delete sshd-legacy | Out-Null
Stop-Service sshd -ErrorAction SilentlyContinue
$oCap = Get-WindowsCapability -Online -Name "OpenSSH.Server*" | Select-Object -First 1
if ($oCap.State -eq "Installed") { Remove-WindowsCapability -Online -Name $oCap.Name | Out-Null }
if (winget list --id Microsoft.OpenSSH.Preview --exact --accept-source-agreements 2>$null | Select-String "Microsoft.OpenSSH.Preview") {
    winget uninstall --id Microsoft.OpenSSH.Preview --exact --silent
}

# Match block added to sshd_config
$sConfig = Join-Path $sSshData "sshd_config"
if (Test-Path $sConfig) {
    $sText = Get-Content $sConfig -Raw
    $sClean = $sText -replace "(?m)\r?\n?^Match User $sUser\r?\n\s+AuthorizedKeysFile [^\r\n]*\r?\n?", ""
    if ($sClean -ne $sText) { [System.IO.File]::WriteAllText($sConfig, $sClean) }
}

$oUser = Get-LocalUser -Name $sUser -ErrorAction SilentlyContinue
if ($oUser) {
    $oProfile = Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $oUser.SID.Value }
    if ($oProfile) { $oProfile | Remove-CimInstance }
    Remove-LocalUser -Name $sUser
}
Remove-Item (Join-Path $sSshData "pssshtest_authorized_keys"), (Join-Path $sSshData "sshd_config_legacy") -ErrorAction SilentlyContinue
Remove-Item (Join-Path $PSScriptRoot "pssshtest.password.txt") -ErrorAction SilentlyContinue
Write-Host "Test environment removed. C:\ProgramData\ssh (host keys, sshd_config) is kept: delete it if you no longer need it." -ForegroundColor Green

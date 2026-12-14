#Requires -RunAsAdministrator
<#
    Test environment for PSSomeSshThings development (run once, as administrator).

    - Installs the Windows "OpenSSH Server" capability, service set to Manual start.
    - Creates a local, non-administrator test account "pssshtest" with a random password, written
      next to this script (pssshtest.password.txt) so the tests can use password authentication.
    - Authorizes the public test keys of keys\*.pub (made by New-SshTestKeys.ps1, run it first) for
      that account (file in ProgramData, read through a "Match User" block of sshd_config).
    - Adds a second sshd service "sshd-legacy" on port 2222 that offers only old algorithms
      (diffie-hellman-group1/14-sha1, group-exchange-sha1, ssh-rsa, aes-cbc, hmac-sha1) to test
      what old network equipment still uses. Manual start too.

    Listening ports: 22 and 2222. Undo everything with Uninstall-SshTestServer.ps1.
#>
$ErrorActionPreference = "Stop"
$sDir = $PSScriptRoot
$sUser = "pssshtest"
$sSshData = Join-Path $env:ProgramData "ssh"

# 1. OpenSSH Server: Windows capability, or the Microsoft build from GitHub (winget) when Windows
#    Update has no package for this Windows build
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    $oCap = Get-WindowsCapability -Online -Name "OpenSSH.Server*" | Select-Object -First 1
    $bInstalled = $false
    if ($oCap -and $oCap.State -ne "Installed") {
        Write-Host "Installing OpenSSH Server (Windows capability) ..." -ForegroundColor Cyan
        try {
            Add-WindowsCapability -Online -Name $oCap.Name | Out-Null
            $bInstalled = $true
        } catch {
            Write-Warning "Windows capability not available: $($_.Exception.Message)"
        }
    }
    if (-not $bInstalled -and -not (Get-Service sshd -ErrorAction SilentlyContinue)) {
        Write-Host "Installing OpenSSH Server (Microsoft.OpenSSH.Preview, winget) ..." -ForegroundColor Cyan
        winget install --id Microsoft.OpenSSH.Preview --exact --scope machine --silent --accept-package-agreements --accept-source-agreements
        if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) { throw "OpenSSH Server installation failed (no sshd service)." }
    }
}
Set-Service sshd -StartupType Manual
Stop-Service sshd -ErrorAction SilentlyContinue
# The first start creates sshd_config and the host keys
Start-Service sshd
Stop-Service sshd

# 2. Test account (not an administrator)
$sChars = [char[]]"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
$aRandom = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($aRandom)
$sPassword = -join ($aRandom | ForEach-Object { $sChars[$_ % $sChars.Length] })
$ssPassword = ConvertTo-SecureString $sPassword -AsPlainText -Force
if (Get-LocalUser -Name $sUser -ErrorAction SilentlyContinue) {
    Set-LocalUser -Name $sUser -Password $ssPassword
} else {
    New-LocalUser -Name $sUser -Password $ssPassword -PasswordNeverExpires -AccountNeverExpires `
        -Description "PSSomeSshThings tests (Uninstall-SshTestServer)" | Out-Null
}
Add-LocalGroupMember -SID "S-1-5-32-545" -Member $sUser -ErrorAction SilentlyContinue   # Users
[System.IO.File]::WriteAllText((Join-Path $sDir "pssshtest.password.txt"), $sPassword)

# 3. Authorized keys of the test account
$sKeysFile = Join-Path $sSshData "pssshtest_authorized_keys"
if (-not (Get-ChildItem (Join-Path $sDir "keys") -Filter *.pub -ErrorAction SilentlyContinue)) { throw "No test keys: run New-SshTestKeys.ps1 first (as the user who runs the tests)." }
$aKeys = Get-ChildItem (Join-Path $sDir "keys") -Filter *.pub | ForEach-Object { (Get-Content $_.FullName -Raw).Trim() } | Sort-Object -Unique
[System.IO.File]::WriteAllText($sKeysFile, (($aKeys -join "`n") + "`n"))
icacls $sKeysFile /inheritance:r /grant "*S-1-5-18:F" "*S-1-5-32-544:F" "${sUser}:R" | Out-Null

# 4. sshd_config: keys file of the test account
$sConfig = Join-Path $sSshData "sshd_config"
$sText = Get-Content $sConfig -Raw
if ($sText -notmatch "Match User $sUser") {
    Add-Content -Path $sConfig -Value "`nMatch User $sUser`n    AuthorizedKeysFile __PROGRAMDATA__/ssh/pssshtest_authorized_keys`n"
}

# 5. Second server with old algorithms only, port 2222
$sLegacyConfig = Join-Path $sSshData "sshd_config_legacy"
$sLegacy = (Get-Content $sConfig -Raw) -replace "(?m)^#?Port .*$", "Port 2222"
$sLegacy = "KexAlgorithms diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1`n" +
           "HostKeyAlgorithms ssh-rsa`n" +
           "PubkeyAcceptedAlgorithms +ssh-rsa`n" +
           "Ciphers aes128-cbc,aes192-cbc,aes256-cbc`n" +
           "MACs hmac-sha1`n" +
           "PidFile __PROGRAMDATA__/ssh/sshd_legacy.pid`n" + $sLegacy
[System.IO.File]::WriteAllText($sLegacyConfig, $sLegacy)
$sSshd = (Get-CimInstance Win32_Service -Filter "Name='sshd'").PathName.Trim('"')
if (-not (Get-Service sshd-legacy -ErrorAction SilentlyContinue)) {
    New-Service -Name "sshd-legacy" -BinaryPathName "`"$sSshd`" -f `"$sLegacyConfig`"" -DisplayName "OpenSSH SSH Server (legacy algorithms, tests)" -StartupType Manual | Out-Null
}

Start-Service sshd
Start-Service sshd-legacy
Write-Host "Ready: sshd on port 22, sshd-legacy on port 2222, test account '$sUser'." -ForegroundColor Green
Get-Service sshd, sshd-legacy | Format-Table Name, Status, StartType

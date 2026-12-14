<#
    Generates the user keys of the tests in .\keys with ssh-keygen (Windows OpenSSH client):
    ed25519, ecdsa 256/384/521, rsa 2048/3072, in OpenSSH, PEM and PKCS#8 formats, with and without
    passphrase ("test-passphrase"). The keys are local to this computer (.\keys is ignored by git):
    Install-SshTestServer.ps1 authorizes them for the test account.

    -Force replaces the existing keys.
#>
Param([switch]$Force)
$ErrorActionPreference = "Stop"
$sKeys = Join-Path $PSScriptRoot "keys"
$sPassphrase = "test-passphrase"
$oKeygen = Get-Command ssh-keygen -ErrorAction SilentlyContinue
if (-not $oKeygen) { throw "ssh-keygen not found: install the Windows OpenSSH client (Settings > Optional features)." }
if ((Test-Path $sKeys) -and (Get-ChildItem $sKeys -File) -and -not $Force) { Write-Host "Keys already in $sKeys (-Force to replace them)."; return }
Remove-Item $sKeys -Recurse -Force -ErrorAction SilentlyContinue
$null = New-Item -ItemType Directory $sKeys

# One key per family; the variants are the same key in another format or with a passphrase
$aFamilies = @(
    @{ Name = "ed25519"; Type = "ed25519"; Bits = 0; Variants = @(@("-enc", "", $true), @("-pkcs8", "PKCS8", $false)) },
    @{ Name = "ecdsa256"; Type = "ecdsa"; Bits = 256; Variants = @(@("-enc", "", $true), @("-pem", "PEM", $false), @("-pkcs8", "PKCS8", $false), @("-pkcs8-enc", "PKCS8", $true)) },
    @{ Name = "ecdsa384"; Type = "ecdsa"; Bits = 384; Variants = @(@("-enc", "", $true), @("-pem-enc", "PEM", $true)) },
    @{ Name = "ecdsa521"; Type = "ecdsa"; Bits = 521; Variants = @(,@("-enc", "", $true)) },
    @{ Name = "rsa2048"; Type = "rsa"; Bits = 2048; Variants = @(@("-enc", "", $true), @("-pem", "PEM", $false), @("-pem-enc", "PEM", $true), @("-pkcs8", "PKCS8", $false), @("-pkcs8-enc", "PKCS8", $true)) },
    @{ Name = "rsa3072"; Type = "rsa"; Bits = 3072; Variants = @(,@("-enc", "", $true)) }
)
function Invoke-Keygen([string]$Arguments, [string]$Name) {
    # Start-Process keeps the empty passphrase arguments ("") that Windows PowerShell 5.1 would drop
    $sOutput = [IO.Path]::GetTempFileName()
    try {
        $oProcess = Start-Process -FilePath $oKeygen.Source -ArgumentList $Arguments -NoNewWindow -Wait -PassThru -RedirectStandardOutput $sOutput
        if ($oProcess.ExitCode -ne 0) { throw "ssh-keygen failed for ${Name}: $(Get-Content $sOutput -Raw)" }
    } finally { Remove-Item $sOutput -ErrorAction SilentlyContinue }
}
$aKeys = New-Object System.Collections.Generic.List[string]
foreach ($hFamily in $aFamilies) {
    $sBase = Join-Path $sKeys $hFamily.Name
    $sArguments = "-q -t $($hFamily.Type) -N `"`" -C `"pssomesshthings-test-$($hFamily.Name)`" -f `"$sBase`""
    if ($hFamily.Bits -gt 0) { $sArguments += " -b $($hFamily.Bits)" }
    Invoke-Keygen $sArguments $hFamily.Name
    $aKeys.Add($hFamily.Name)
    foreach ($aVariant in $hFamily.Variants) {
        $sName = $hFamily.Name + $aVariant[0]
        $sFile = Join-Path $sKeys $sName
        Copy-Item $sBase $sFile
        Copy-Item "$sBase.pub" "$sFile.pub"
        $sNew = if ($aVariant[2]) { $sPassphrase } else { "" }
        $sArguments = "-q -p -P `"`" -N `"$sNew`" -f `"$sFile`""
        if ($aVariant[1]) { $sArguments += " -m $($aVariant[1])" }
        Invoke-Keygen $sArguments $sName
        $aKeys.Add($sName)
    }
}
Write-Host "$($aKeys.Count) keys generated in $sKeys (passphrase of the -enc keys: $sPassphrase)." -ForegroundColor Green

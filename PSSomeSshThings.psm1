# The SSH client relies on PSSomeCryptoThings (sibling module folder or PSModulePath)
if (-not (Get-Command Get-CryptoHash -ErrorAction SilentlyContinue)) {
    $sCryptoModule = Join-Path (Split-Path $PSScriptRoot) 'PSSomeCryptoThings\PSSomeCryptoThings.psd1'
    if (Test-Path $sCryptoModule) { Import-Module $sCryptoModule -Global -ErrorAction Stop }
    else { Import-Module PSSomeCryptoThings -Global -ErrorAction Stop }
}

# Load all .ps1 functions from the module directory and subdirectories
foreach ($Script in (Get-ChildItem -Path $PSScriptRoot -Filter '*.ps1' -File -Recurse -FollowSymlink)) {
    try {
        . $Script.FullName
    } catch {
        Write-Error "Failed to load $($Script.FullName): $_"
    }
}

# Module-wide state: algorithm tables, Diffie-Hellman groups, window and packet sizes
Initialize-SshModuleState
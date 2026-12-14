# The SSH client relies on PSSomeCryptoThings and PSSomeShellThings (sibling module folders or PSModulePath)
foreach ($aDependency in @(@('PSSomeCryptoThings', 'Get-CryptoHash'), @('PSSomeShellThings', 'New-ShellState'))) {
    if (-not (Get-Command $aDependency[1] -ErrorAction SilentlyContinue)) {
        $sDependency = Join-Path (Split-Path $PSScriptRoot) "$($aDependency[0])\$($aDependency[0]).psd1"
        if (Test-Path $sDependency) { Import-Module $sDependency -Global -ErrorAction Stop }
        else { Import-Module $aDependency[0] -Global -ErrorAction Stop }
    }
}

# Load all .ps1 functions from the functions directory and its subdirectories (not the tests)
foreach ($Script in (Get-ChildItem -Path (Join-Path $PSScriptRoot 'functions') -Filter '*.ps1' -File -Recurse -FollowSymlink)) {
    try {
        . $Script.FullName
    } catch {
        Write-Error "Failed to load $($Script.FullName): $_"
    }
}

# Former names of the shell cmdlets, now in PSSomeShellThings
Set-Alias -Name Invoke-SshShellCommand -Value Invoke-ShellCommand
Set-Alias -Name Send-SshShell -Value Send-ShellText
Set-Alias -Name Read-SshShell -Value Read-ShellText
Set-Alias -Name Wait-SshShell -Value Wait-ShellPattern
Set-Alias -Name Close-SshShell -Value Close-Shell

# Module-wide state: algorithm tables, Diffie-Hellman groups, window and packet sizes
Initialize-SshModuleState
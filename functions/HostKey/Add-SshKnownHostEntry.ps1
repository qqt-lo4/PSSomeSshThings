function Add-SshKnownHostEntry {
    <#
    .SYNOPSIS
        Adds a host key to a known_hosts file.

    .DESCRIPTION
        Appends "host keytype base64" (OpenSSH format), creating the file and its folder if needed.

    .PARAMETER Path
        known_hosts file.

    .PARAMETER HostName
        Host name or address.

    .PARAMETER Port
        TCP port.

    .PARAMETER HostKey
        Public key (ConvertFrom-SshPublicKeyBlob).

    .EXAMPLE
        Add-SshKnownHostEntry -Path "$HOME\.ssh\known_hosts" -HostName sw01 -HostKey $oKey

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$HostName,
        [int]$Port = 22,
        [Parameter(Mandatory)]
        [object]$HostKey
    )
    $sHost = if ($Port -eq 22) { $HostName.ToLowerInvariant() } else { "[$($HostName.ToLowerInvariant())]:$Port" }
    $sFolder = Split-Path -Parent $Path
    if ($sFolder -and -not (Test-Path -LiteralPath $sFolder)) { New-Item -ItemType Directory -Path $sFolder -Force | Out-Null }
    $sLine = "$sHost $($HostKey.KeyType) $([Convert]::ToBase64String($HostKey.Blob))"
    $sPrefix = ""
    if ((Test-Path -LiteralPath $Path) -and (Get-Item -LiteralPath $Path).Length -gt 0) {
        $aLast = [System.IO.File]::ReadAllBytes($Path)
        if ($aLast[$aLast.Length - 1] -ne 10) { $sPrefix = "`n" }
    }
    [System.IO.File]::AppendAllText($Path, $sPrefix + $sLine + "`n", (New-Object System.Text.UTF8Encoding $false))
}

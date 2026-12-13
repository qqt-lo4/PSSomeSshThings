function Get-SshKnownHostEntry {
    <#
    .SYNOPSIS
        Returns the known_hosts entries that apply to a host.

    .DESCRIPTION
        Reads an OpenSSH known_hosts file: plain host lists ("host1,host2", "[host]:port"), hashed
        names ("|1|salt|hash"), wildcards (* and ?) and negated patterns ("!host"). "@revoked" lines
        are returned with Revoked = $true; "@cert-authority" lines are ignored.

    .PARAMETER Path
        known_hosts file.

    .PARAMETER HostName
        Host name or address as used to connect.

    .PARAMETER Port
        TCP port (entries for a port other than 22 are written "[host]:port").

    .OUTPUTS
        PSCustomObject: KeyType, Blob, Revoked, Line.

    .EXAMPLE
        Get-SshKnownHostEntry -Path "$HOME\.ssh\known_hosts" -HostName sw01

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$HostName,
        [int]$Port = 22
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $sHost = if ($Port -eq 22) { $HostName.ToLowerInvariant() } else { "[$($HostName.ToLowerInvariant())]:$Port" }
    $iLineNumber = 0
    foreach ($sLine in [System.IO.File]::ReadAllLines($Path)) {
        $iLineNumber++
        $sTrim = $sLine.Trim()
        if (-not $sTrim -or $sTrim.StartsWith("#")) { continue }
        $aFields = @($sTrim -split '\s+')
        $bRevoked = $false
        if ($aFields[0].StartsWith("@")) {
            if ($aFields[0] -eq "@revoked") { $bRevoked = $true } else { continue }
            $aFields = @($aFields | Select-Object -Skip 1)
        }
        if ($aFields.Count -lt 3) { continue }
        if (-not (Test-SshKnownHostPattern -Pattern $aFields[0] -HostName $sHost)) { continue }
        try { $aBlob = [Convert]::FromBase64String($aFields[2]) } catch { continue }
        [pscustomobject]@{ KeyType = $aFields[1]; Blob = $aBlob; Revoked = $bRevoked; Line = $iLineNumber }
    }
}

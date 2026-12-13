function Test-SshKnownHostPattern {
    <#
    .SYNOPSIS
        Tells whether the host field of a known_hosts line matches a host (internal).

    .PARAMETER Pattern
        Host field: comma separated patterns, or a hashed name "|1|salt|hash".

    .PARAMETER HostName
        Host as written in known_hosts ("host" or "[host]:port"), lower case.

    .OUTPUTS
        System.Boolean

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string]$Pattern, [string]$HostName)
    if ($Pattern.StartsWith("|1|")) {
        $aParts = $Pattern.Split("|")
        if ($aParts.Count -lt 4) { return $false }
        try {
            $aSalt = [Convert]::FromBase64String($aParts[2])
            $aExpected = [Convert]::FromBase64String($aParts[3])
        } catch { return $false }
        $aHash = Get-CryptoHmac SHA1 $aSalt ([System.Text.Encoding]::ASCII.GetBytes($HostName))
        return (Test-CryptoBytesEqual $aHash $aExpected)
    }
    $bMatch = $false
    foreach ($sItem in $Pattern.ToLowerInvariant().Split(",")) {
        $bNegate = $sItem.StartsWith("!")
        if ($bNegate) { $sItem = $sItem.Substring(1) }
        $sRegex = "^" + [regex]::Escape($sItem).Replace("\*", ".*").Replace("\?", ".") + "$"
        if ($HostName -match $sRegex) {
            if ($bNegate) { return $false }
            $bMatch = $true
        }
    }
    return $bMatch
}

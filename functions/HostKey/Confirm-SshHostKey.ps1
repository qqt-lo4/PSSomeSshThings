function Confirm-SshHostKey {
    <#
    .SYNOPSIS
        Checks the server host key against the pinned fingerprints or the known_hosts file (internal).

    .DESCRIPTION
        - Pinned fingerprints (-HostKeyFingerprint): the key must match one of them. For an SSH-1
          host key, the MD5 fingerprint shown by PuTTY ("1024 aa:bb:..." or "aa:bb:...") is accepted too.
        - Policy None: no check (a warning shows the fingerprint).
        - A recorded key of the same type that differs: refused, whatever the policy (the key may
          have been replaced by an attacker). A revoked key is refused too.
        - Unknown key: added with AcceptNew (warning), refused with Strict.

    .PARAMETER Session
        SSH session.

    .PARAMETER HostKey
        Public key presented by the server.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $HostKey)
    $oOptions = $Session.Options
    $sName = $Session.ComputerName
    $sKeyText = "$($HostKey.KeyType) $($HostKey.Fingerprint)"
    $sSsh1 = if ($HostKey.PSObject.Properties["FingerprintSsh1"]) { $HostKey.FingerprintSsh1 -replace '^MD5:', '' } else { $null }
    if ($sSsh1) { $sKeyText += ", PuTTY SSH-1 fingerprint $sSsh1" }
    if ($oOptions.HostKeyReadOnly) { return }

    if ($oOptions.HostKeyFingerprint) {
        foreach ($sPin in $oOptions.HostKeyFingerprint) {
            $sNormalized = $sPin.Trim()
            # MD5 pins: "MD5:aa:bb:...", "aa:bb:...", or as PuTTY shows it "1024 aa:bb:..."
            $sMd5Pin = ($sNormalized -replace '^\d+\s+', '' -replace '^MD5:', '').ToLowerInvariant()
            if ($sNormalized -eq $HostKey.Fingerprint -or $sNormalized.TrimEnd("=") -eq $HostKey.Fingerprint -or
                ("SHA256:" + $sNormalized.TrimEnd("=")) -eq $HostKey.Fingerprint -or
                $sMd5Pin -eq ($HostKey.FingerprintMD5 -replace '^MD5:', '') -or ($sSsh1 -and $sMd5Pin -eq $sSsh1)) {
                Write-Verbose "Host key of $sName matches the pinned fingerprint."
                return
            }
        }
        throw "The host key of $sName ($sKeyText) does not match the expected fingerprint. Connection refused."
    }
    if ($oOptions.HostKeyPolicy -eq "None") {
        Write-Warning "Host key of $sName not checked (HostKeyPolicy None): $sKeyText"
        return
    }

    $aEntries = @(Get-SshKnownHostEntry -Path $oOptions.KnownHostsPath -HostName $sName -Port $Session.Port)
    foreach ($oEntry in $aEntries | Where-Object { $_.Revoked }) {
        if (Test-CryptoBytesEqual $oEntry.Blob $HostKey.Blob) { throw "The host key of $sName is marked @revoked in $($oOptions.KnownHostsPath). Connection refused." }
    }
    $aSameType = @($aEntries | Where-Object { -not $_.Revoked -and $_.KeyType -eq $HostKey.KeyType })
    foreach ($oEntry in $aSameType) {
        if (Test-CryptoBytesEqual $oEntry.Blob $HostKey.Blob) {
            Write-Verbose "Host key of $sName found in $($oOptions.KnownHostsPath) (line $($oEntry.Line))."
            return
        }
    }
    if ($aSameType.Count -gt 0) {
        throw ("WARNING: THE HOST KEY OF $sName HAS CHANGED ($sKeyText). Someone could be intercepting the connection, " +
               "or the key was legitimately replaced. If so, remove line $($aSameType[0].Line) of $($oOptions.KnownHostsPath). Connection refused.")
    }
    if ($oOptions.HostKeyPolicy -eq "Strict") {
        throw "Unknown host key for $sName ($sKeyText): add it to $($oOptions.KnownHostsPath) or use -HostKeyPolicy AcceptNew / -HostKeyFingerprint. Connection refused."
    }
    Add-SshKnownHostEntry -Path $oOptions.KnownHostsPath -HostName $sName -Port $Session.Port -HostKey $HostKey
    Write-Warning "Permanently added $sName ($sKeyText) to $($oOptions.KnownHostsPath)."
}

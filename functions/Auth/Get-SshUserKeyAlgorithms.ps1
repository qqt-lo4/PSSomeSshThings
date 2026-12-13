function Get-SshUserKeyAlgorithms {
    <#
    .SYNOPSIS
        Lists the signature algorithms to try with a user key (internal).

    .DESCRIPTION
        For RSA keys: rsa-sha2-512 and rsa-sha2-256 (only those the server announces in
        server-sig-algs, when it does), then ssh-rsa (SHA-1) if old algorithms are allowed.

    .PARAMETER Session
        SSH session.

    .PARAMETER Key
        SSH key.

    .OUTPUTS
        System.String[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Key)
    if ($Key.KeyType -ne "ssh-rsa") { return ,([string[]]@($Key.KeyType)) }
    $aCandidates = @("rsa-sha2-512", "rsa-sha2-256")
    if ($Session.Options.AllowLegacyAlgorithms -or $Session.Options.HostKeyAlgorithms -contains "ssh-rsa") { $aCandidates += "ssh-rsa" }
    if ($Session.ServerSignatureAlgorithms.Count -gt 0) {
        $aAnnounced = @($aCandidates | Where-Object { $Session.ServerSignatureAlgorithms -contains $_ })
        if ($aAnnounced.Count -gt 0) { return ,([string[]]$aAnnounced) }
    }
    return ,([string[]]$aCandidates)
}

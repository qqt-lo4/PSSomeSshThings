function Get-SshDerivedKey {
    <#
    .SYNOPSIS
        Derives an encryption, IV or MAC key from the shared secret (RFC 4253 section 7.2) (internal).

    .PARAMETER K
        Shared secret.

    .PARAMETER H
        Exchange hash.

    .PARAMETER SessionId
        Session identifier (exchange hash of the first key exchange).

    .PARAMETER Hash
        Hash algorithm of the key exchange.

    .PARAMETER Letter
        "A" to "F".

    .PARAMETER Length
        Key length in bytes.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([System.Numerics.BigInteger]$K, [byte[]]$H, [byte[]]$SessionId, [string]$Hash, [string]$Letter, [int]$Length)
    $oPrefix = New-SshWriter
    Write-SshMpint $oPrefix $K
    Write-SshRaw $oPrefix $H
    $aPrefix = $oPrefix.ToArray()
    $aKey = Get-CryptoHash $Hash (Join-CryptoBytes $aPrefix ([System.Text.Encoding]::ASCII.GetBytes($Letter)) $SessionId)
    while ($aKey.Length -lt $Length) {
        $aKey = Join-CryptoBytes $aKey (Get-CryptoHash $Hash (Join-CryptoBytes $aPrefix $aKey))
    }
    return ,(Get-CryptoSubBytes $aKey 0 $Length)
}

function Protect-Ssh1SessionKey {
    <#
    .SYNOPSIS
        Encrypts the SSH-1 session key with the server key and the host key (internal).

    .DESCRIPTION
        The first 16 bytes of the session key are XORed with the session id, the result is read as a
        big-endian integer and encrypted with RSA PKCS#1 v1.5 (block type 2) by the key with the
        smaller modulus, then by the other one. The larger modulus must be at least 128 bits longer.

    .PARAMETER SessionKey
        Session key (32 bytes).

    .PARAMETER SessionId
        Session id (16 bytes).

    .PARAMETER ServerKey
        Server key: hashtable E, N.

    .PARAMETER HostKey
        Host key: hashtable E, N.

    .OUTPUTS
        System.Numerics.BigInteger

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([byte[]]$SessionKey, [byte[]]$SessionId, $ServerKey, $HostKey)
    $aMixed = [byte[]]$SessionKey.Clone()
    for ($i = 0; $i -lt 16; $i++) { $aMixed[$i] = $aMixed[$i] -bxor $SessionId[$i] }
    $aKeys = if ($ServerKey.N -lt $HostKey.N) { @($ServerKey, $HostKey) } else { @($HostKey, $ServerKey) }
    $iSmall = Get-CryptoBitLength $aKeys[0].N
    $iLarge = Get-CryptoBitLength $aKeys[1].N
    if ($iLarge -lt $iSmall + 128) { throw "Invalid SSH-1 keys: the moduli ($iSmall and $iLarge bits) must differ by at least 128 bits." }
    $oValue = ConvertTo-CryptoBigInteger $aMixed
    foreach ($oKey in $aKeys) {
        $aMessage = ConvertFrom-CryptoBigInteger $oValue
        $iSize = [int][Math]::Floor(((Get-CryptoBitLength $oKey.N) + 7) / 8)
        if ($aMessage.Length -gt $iSize - 11) { throw "SSH-1 RSA key too short ($iSize bytes) for the session key." }
        # PKCS#1 v1.5 block type 2: 00 02, non-zero random padding, 00, message
        $aBlock = New-Object byte[] $iSize
        $aBlock[1] = 2
        $iPad = $iSize - 3 - $aMessage.Length
        $aPadding = New-Object byte[] $iPad
        $script:SshRng.GetBytes($aPadding)
        $aOne = New-Object byte[] 1
        for ($i = 0; $i -lt $iPad; $i++) {
            while ($aPadding[$i] -eq 0) { $script:SshRng.GetBytes($aOne); $aPadding[$i] = $aOne[0] }
        }
        [System.Buffer]::BlockCopy($aPadding, 0, $aBlock, 2, $iPad)
        [System.Buffer]::BlockCopy($aMessage, 0, $aBlock, 3 + $iPad, $aMessage.Length)
        $oValue = [System.Numerics.BigInteger]::ModPow((ConvertTo-CryptoBigInteger $aBlock), $oKey.E, $oKey.N)
    }
    return $oValue
}

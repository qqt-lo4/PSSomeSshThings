function New-Ssh1Cipher {
    <#
    .SYNOPSIS
        Creates the SSH-1 "3des" cipher of one direction (internal).

    .DESCRIPTION
        SSH-1 does not use standard 3DES (EDE on each block, one CBC chain) but three separate DES
        CBC passes, each with its own chain, all starting from a zero IV and going on from packet
        to packet:
        - sending: encrypt with key 1, decrypt with key 2, encrypt with key 3;
        - receiving: decrypt with key 3, encrypt with key 2, decrypt with key 1.
        Keys 1, 2 and 3 are bytes 0-7, 8-15 and 16-23 of the session key.

    .PARAMETER SessionKey
        Session key (32 bytes).

    .PARAMETER Encrypt
        $true for the sending direction, $false for the receiving direction.

    .OUTPUTS
        PSCustomObject: Transforms (the three passes in order), Providers.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([byte[]]$SessionKey, [bool]$Encrypt)
    $aKeys = @((Get-CryptoSubBytes $SessionKey 0 8), (Get-CryptoSubBytes $SessionKey 8 8), (Get-CryptoSubBytes $SessionKey 16 8))
    $aPasses = if ($Encrypt) { @(@(0, $true), @(1, $false), @(2, $true)) } else { @(@(2, $false), @(1, $true), @(0, $false)) }
    $aTransforms = New-Object System.Collections.Generic.List[object]
    $aProviders = New-Object System.Collections.Generic.List[object]
    foreach ($aPass in $aPasses) {
        $oDes = [System.Security.Cryptography.DES]::Create()
        $oDes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $oDes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $aIv = New-Object byte[] 8
        $oTransform = if ($aPass[1]) { $oDes.CreateEncryptor($aKeys[$aPass[0]], $aIv) } else { $oDes.CreateDecryptor($aKeys[$aPass[0]], $aIv) }
        $aTransforms.Add($oTransform)
        $aProviders.Add($oDes)
    }
    return [pscustomobject]@{ Name = "3des"; Transforms = $aTransforms.ToArray(); Providers = $aProviders.ToArray() }
}

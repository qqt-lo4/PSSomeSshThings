function Test-SshSignature {
    <#
    .SYNOPSIS
        Verifies an SSH signature blob made with a public key.

    .DESCRIPTION
        Handles ssh-ed25519, ecdsa-sha2-nistp256/384/521 and RSA with SHA-256 (rsa-sha2-256), SHA-512
        (rsa-sha2-512) or SHA-1 (ssh-rsa). The signature algorithm must match the expected one.

    .PARAMETER PublicKey
        Public key (ConvertFrom-SshPublicKeyBlob).

    .PARAMETER Data
        Signed data.

    .PARAMETER Signature
        Signature blob (string algorithm, string signature).

    .PARAMETER Algorithm
        Expected signature algorithm (host key algorithm negotiated).

    .OUTPUTS
        System.Boolean

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param(
        [Parameter(Mandatory)]
        [object]$PublicKey,
        [Parameter(Mandatory)]
        [byte[]]$Data,
        [Parameter(Mandatory)]
        [byte[]]$Signature,
        [Parameter(Mandatory)]
        [string]$Algorithm
    )
    $oReader = New-SshReader $Signature
    $sFormat = Read-SshText $oReader ([System.Text.Encoding]::ASCII)
    $aSig = Read-SshBytes $oReader
    if ($sFormat -ne $Algorithm) { return $false }
    switch ($PublicKey.KeyType) {
        "ssh-ed25519" { return (Test-CryptoEd25519Signature -PublicKey $PublicKey.PublicKey -Message $Data -Signature $aSig) }
        "ssh-rsa" {
            $sHash = $script:SshHostKeyAlgorithms[$sFormat].Hash
            if (-not $sHash) { return $false }
            return (Test-CryptoRsaSignature -Modulus $PublicKey.N -Exponent $PublicKey.E -HashAlgorithm $sHash -Data $Data -Signature $aSig)
        }
        default {
            if ($PublicKey.KeyType -notlike "ecdsa-sha2-*") { return $false }
            $oSigReader = New-SshReader $aSig
            $oR = Read-SshMpint $oSigReader
            $oS = Read-SshMpint $oSigReader
            return (Test-CryptoEcdsaSignature -Curve $PublicKey.Curve -PublicKey $PublicKey.PublicKey -Data $Data -R $oR -S $oS)
        }
    }
}

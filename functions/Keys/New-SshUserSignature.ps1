function New-SshUserSignature {
    <#
    .SYNOPSIS
        Signs data with an SSH private key and returns the SSH signature blob.

    .PARAMETER Key
        SSH key (Import-SshKey).

    .PARAMETER Data
        Data to sign.

    .PARAMETER Algorithm
        Signature algorithm: ssh-ed25519, ecdsa-sha2-nistp*, rsa-sha2-512, rsa-sha2-256 or ssh-rsa.

    .OUTPUTS
        System.Byte[] (string algorithm, string signature).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param(
        [Parameter(Mandatory)]
        [object]$Key,
        [Parameter(Mandatory)]
        [byte[]]$Data,
        [Parameter(Mandatory)]
        [string]$Algorithm
    )
    $oPrivate = $Key.PrivateKey
    $oWriter = New-SshWriter
    Write-SshString $oWriter $Algorithm
    switch ($oPrivate.Algorithm) {
        "Ed25519" {
            Write-SshString $oWriter (New-CryptoEd25519Signature -Seed $oPrivate.Seed -Message $Data -PublicKey $oPrivate.PublicKey)
        }
        "ECDSA" {
            $oSig = New-CryptoEcdsaSignature -Curve $oPrivate.Curve -PrivateKey $oPrivate.D -Data $Data
            $oInner = New-SshWriter
            Write-SshMpint $oInner $oSig.R
            Write-SshMpint $oInner $oSig.S
            Write-SshString $oWriter $oInner.ToArray()
        }
        "RSA" {
            $sHash = $script:SshHostKeyAlgorithms[$Algorithm].Hash
            if (-not $sHash) { throw "Invalid RSA signature algorithm: $Algorithm." }
            Write-SshString $oWriter (New-CryptoRsaSignature -Key $oPrivate -HashAlgorithm $sHash -Data $Data)
        }
    }
    return ,$oWriter.ToArray()
}

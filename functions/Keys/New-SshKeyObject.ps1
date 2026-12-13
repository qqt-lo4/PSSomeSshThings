function New-SshKeyObject {
    <#
    .SYNOPSIS
        Builds the SSH key object from a private key of PSSomeCryptoThings (internal).

    .PARAMETER PrivateKey
        Private key: RSA (N, E, D...), ECDSA (Curve, D, PublicKey) or Ed25519 (Seed, PublicKey).

    .PARAMETER Comment
        Key comment.

    .PARAMETER Format
        Source format (OpenSSH, PEM, PuTTY).

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.Key).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($PrivateKey, [string]$Comment, [string]$Format)
    $oWriter = New-SshWriter
    switch ($PrivateKey.Algorithm) {
        "RSA" {
            $sType = "ssh-rsa"
            Write-SshString $oWriter $sType
            Write-SshMpint $oWriter $PrivateKey.E
            Write-SshMpint $oWriter $PrivateKey.N
            $iBits = Get-CryptoBitLength $PrivateKey.N
        }
        "ECDSA" {
            $sType = "ecdsa-sha2-$($PrivateKey.Curve)"
            Write-SshString $oWriter $sType
            Write-SshString $oWriter $PrivateKey.Curve
            Write-SshString $oWriter $PrivateKey.PublicKey
            $iBits = @{ nistp256 = 256; nistp384 = 384; nistp521 = 521 }[$PrivateKey.Curve]
        }
        "Ed25519" {
            $sType = "ssh-ed25519"
            Write-SshString $oWriter $sType
            Write-SshString $oWriter $PrivateKey.PublicKey
            $iBits = 256
        }
        default { throw "Unsupported key algorithm: $($PrivateKey.Algorithm)" }
    }
    $aBlob = $oWriter.ToArray()
    $sPublic = "$sType $([Convert]::ToBase64String($aBlob))"
    if ($Comment) { $sPublic += " $Comment" }
    return [pscustomobject]@{
        PSTypeName    = "PSSomeSshThings.Key"
        KeyType       = $sType
        Bits          = $iBits
        Fingerprint   = Get-SshKeyFingerprint $aBlob
        Comment       = $Comment
        PublicKey     = $sPublic
        PublicKeyBlob = $aBlob
        Format        = $Format
        PrivateKey    = $PrivateKey
    }
}

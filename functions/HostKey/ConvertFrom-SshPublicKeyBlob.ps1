function ConvertFrom-SshPublicKeyBlob {
    <#
    .SYNOPSIS
        Decodes an SSH public key blob (ssh-ed25519, ecdsa-sha2-nistp*, ssh-rsa).

    .PARAMETER Blob
        The public key blob (as in known_hosts or authorized_keys, base64-decoded).

    .OUTPUTS
        PSCustomObject: KeyType, Blob, Fingerprint (SHA256), FingerprintMD5, Bits, and the key
        values (PublicKey for Ed25519 / ECDSA with Curve, E and N for RSA).

    .EXAMPLE
        ConvertFrom-SshPublicKeyBlob ([Convert]::FromBase64String($sBase64))

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param(
        [Parameter(Mandatory, Position = 0)]
        [byte[]]$Blob
    )
    $oReader = New-SshReader $Blob
    $sType = Read-SshText $oReader ([System.Text.Encoding]::ASCII)
    $oKey = [ordered]@{ PSTypeName = "PSSomeSshThings.PublicKey"; KeyType = $sType; Blob = $Blob }
    switch -Regex ($sType) {
        '^ssh-ed25519$' {
            $oKey.PublicKey = Read-SshBytes $oReader
            if ($oKey.PublicKey.Length -ne 32) { throw "Invalid ssh-ed25519 public key." }
            $oKey.Bits = 256
        }
        '^ecdsa-sha2-(nistp256|nistp384|nistp521)$' {
            $sCurve = Read-SshText $oReader ([System.Text.Encoding]::ASCII)
            if ("ecdsa-sha2-$sCurve" -ne $sType) { throw "Inconsistent ECDSA public key ($sType / $sCurve)." }
            $oKey.Curve = $sCurve
            $oKey.PublicKey = Read-SshBytes $oReader
            $oKey.Bits = @{ nistp256 = 256; nistp384 = 384; nistp521 = 521 }[$sCurve]
        }
        '^ssh-rsa$' {
            $oKey.E = Read-SshMpint $oReader
            $oKey.N = Read-SshMpint $oReader
            $oKey.Bits = Get-CryptoBitLength $oKey.N
        }
        default { throw "Unsupported public key type: $sType" }
    }
    $oKey.Fingerprint = Get-SshKeyFingerprint $Blob
    $oKey.FingerprintMD5 = Get-SshKeyFingerprint $Blob -MD5
    return [pscustomobject]$oKey
}

function Invoke-SshKexEcdh {
    <#
    .SYNOPSIS
        Key exchange ecdh-sha2-nistp256/384/521 (RFC 5656) (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER HashAlgorithm
        Exchange hash.

    .PARAMETER Definition
        Algorithm definition (Curve).

    .PARAMETER ClientKexInit
        Client KEXINIT.

    .PARAMETER ServerKexInit
        Server KEXINIT.

    .OUTPUTS
        PSCustomObject: SharedSecret, ExchangeHash, HostKeyBlob, Signature.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [string]$HashAlgorithm, $Definition, [byte[]]$ClientKexInit, [byte[]]$ServerKexInit)
    $oPair = New-CryptoEcKeyPair $Definition.Curve
    $oWriter = New-SshWriter 30
    Write-SshString $oWriter $oPair.PublicKey
    Send-SshPacket $Session $oWriter.ToArray()
    $oReader = New-SshReader (Receive-SshKexPacket $Session @(31)) 1
    $aHostKey = Read-SshBytes $oReader
    $aServerPublic = Read-SshBytes $oReader
    $aSignature = Read-SshBytes $oReader
    $oK = Invoke-CryptoEcdh -Curve $Definition.Curve -PrivateKey $oPair.PrivateKey -PeerPublicKey $aServerPublic
    $oHash = New-SshExchangeHashWriter $Session $ClientKexInit $ServerKexInit $aHostKey
    Write-SshString $oHash $oPair.PublicKey
    Write-SshString $oHash $aServerPublic
    Write-SshMpint $oHash $oK
    return [pscustomobject]@{
        SharedSecret = $oK; ExchangeHash = (Get-CryptoHash $HashAlgorithm $oHash.ToArray())
        HostKeyBlob = $aHostKey; Signature = $aSignature
    }
}

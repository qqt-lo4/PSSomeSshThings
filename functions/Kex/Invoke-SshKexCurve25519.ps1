function Invoke-SshKexCurve25519 {
    <#
    .SYNOPSIS
        Key exchange curve25519-sha256 (RFC 8731) (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER HashAlgorithm
        Exchange hash (SHA256).

    .PARAMETER Definition
        Algorithm definition.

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
    $oPair = New-CryptoX25519KeyPair
    $oWriter = New-SshWriter 30
    Write-SshString $oWriter $oPair.PublicKey
    Send-SshPacket $Session $oWriter.ToArray()
    $oReader = New-SshReader (Receive-SshKexPacket $Session @(31)) 1
    $aHostKey = Read-SshBytes $oReader
    $aServerPublic = Read-SshBytes $oReader
    $aSignature = Read-SshBytes $oReader
    if ($aServerPublic.Length -ne 32) { throw "Invalid curve25519 public key from $($Session.ComputerName)." }
    # The shared secret bytes are encoded as an mpint read big-endian (RFC 8731 section 3.1)
    $oK = ConvertTo-CryptoBigInteger (Invoke-CryptoX25519 -Scalar $oPair.PrivateKey -U $aServerPublic)
    $oHash = New-SshExchangeHashWriter $Session $ClientKexInit $ServerKexInit $aHostKey
    Write-SshString $oHash $oPair.PublicKey
    Write-SshString $oHash $aServerPublic
    Write-SshMpint $oHash $oK
    return [pscustomobject]@{
        SharedSecret = $oK; ExchangeHash = (Get-CryptoHash $HashAlgorithm $oHash.ToArray())
        HostKeyBlob = $aHostKey; Signature = $aSignature
    }
}

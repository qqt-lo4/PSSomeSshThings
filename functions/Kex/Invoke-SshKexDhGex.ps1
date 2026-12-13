function Invoke-SshKexDhGex {
    <#
    .SYNOPSIS
        Key exchange diffie-hellman-group-exchange-sha256 / sha1 (RFC 4419) (internal).

    .DESCRIPTION
        Asks the server for a group of at least 2048 bits (1024 with -AllowLegacyAlgorithms),
        preferably 3072, at most 8192.

    .PARAMETER Session
        SSH session.

    .PARAMETER HashAlgorithm
        Exchange hash.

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
    $iMin = $Session.Options.GexMinimumBits; $iPreferred = 3072; $iMax = 8192
    $oWriter = New-SshWriter 34
    Write-SshUInt32 $oWriter $iMin; Write-SshUInt32 $oWriter $iPreferred; Write-SshUInt32 $oWriter $iMax
    Send-SshPacket $Session $oWriter.ToArray()
    $oReader = New-SshReader (Receive-SshKexPacket $Session @(31)) 1
    $oP = Read-SshMpint $oReader
    $oG = Read-SshMpint $oReader
    $iBits = Get-CryptoBitLength $oP
    if ($iBits -lt $iMin -or $iBits -gt $iMax) { throw "The server proposed a $iBits-bit Diffie-Hellman group, outside [$iMin, $iMax]." }
    if ($oG -le 1 -or $oG -ge ($oP - 1)) { throw "Invalid Diffie-Hellman generator from the server." }
    $oPair = New-SshDhPrivateExponent $oP $oG
    $oWriter = New-SshWriter 32
    Write-SshMpint $oWriter $oPair.E
    Send-SshPacket $Session $oWriter.ToArray()
    $oReader = New-SshReader (Receive-SshKexPacket $Session @(33)) 1
    $aHostKey = Read-SshBytes $oReader
    $oF = Read-SshMpint $oReader
    $aSignature = Read-SshBytes $oReader
    Test-SshDhPublicValue $oF $oP
    $oK = [bigint]::ModPow($oF, $oPair.X, $oP)
    $oHash = New-SshExchangeHashWriter $Session $ClientKexInit $ServerKexInit $aHostKey
    Write-SshUInt32 $oHash $iMin; Write-SshUInt32 $oHash $iPreferred; Write-SshUInt32 $oHash $iMax
    Write-SshMpint $oHash $oP
    Write-SshMpint $oHash $oG
    Write-SshMpint $oHash $oPair.E
    Write-SshMpint $oHash $oF
    Write-SshMpint $oHash $oK
    return [pscustomobject]@{
        SharedSecret = $oK; ExchangeHash = (Get-CryptoHash $HashAlgorithm $oHash.ToArray())
        HostKeyBlob = $aHostKey; Signature = $aSignature
    }
}

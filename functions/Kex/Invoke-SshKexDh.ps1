function Invoke-SshKexDh {
    <#
    .SYNOPSIS
        Key exchange with a fixed Diffie-Hellman group (group1, group14, group16) (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER HashAlgorithm
        Exchange hash.

    .PARAMETER Definition
        Algorithm definition (Group).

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
    $oP = $script:SshDhGroups[$Definition.Group]
    $oG = [bigint]2
    $oPair = New-SshDhPrivateExponent $oP $oG
    $oWriter = New-SshWriter 30
    Write-SshMpint $oWriter $oPair.E
    Send-SshPacket $Session $oWriter.ToArray()
    $oReader = New-SshReader (Receive-SshKexPacket $Session @(31)) 1
    $aHostKey = Read-SshBytes $oReader
    $oF = Read-SshMpint $oReader
    $aSignature = Read-SshBytes $oReader
    Test-SshDhPublicValue $oF $oP
    $oK = [bigint]::ModPow($oF, $oPair.X, $oP)
    $oHash = New-SshExchangeHashWriter $Session $ClientKexInit $ServerKexInit $aHostKey
    Write-SshMpint $oHash $oPair.E
    Write-SshMpint $oHash $oF
    Write-SshMpint $oHash $oK
    return [pscustomobject]@{
        SharedSecret = $oK; ExchangeHash = (Get-CryptoHash $HashAlgorithm $oHash.ToArray())
        HostKeyBlob = $aHostKey; Signature = $aSignature
    }
}

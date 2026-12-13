function Read-SshKexInit {
    <#
    .SYNOPSIS
        Reads a KEXINIT message (internal).

    .PARAMETER Payload
        The message.

    .OUTPUTS
        PSCustomObject with the ten name-lists and FirstKexPacketFollows.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([byte[]]$Payload)
    $oReader = New-SshReader $Payload 17
    return [pscustomobject]@{
        Kex                   = Read-SshNameList $oReader
        HostKey               = Read-SshNameList $oReader
        CipherClientToServer  = Read-SshNameList $oReader
        CipherServerToClient  = Read-SshNameList $oReader
        MacClientToServer     = Read-SshNameList $oReader
        MacServerToClient     = Read-SshNameList $oReader
        CompressionC2S        = Read-SshNameList $oReader
        CompressionS2C        = Read-SshNameList $oReader
        LanguageC2S           = Read-SshNameList $oReader
        LanguageS2C           = Read-SshNameList $oReader
        FirstKexPacketFollows = Read-SshBoolean $oReader
    }
}

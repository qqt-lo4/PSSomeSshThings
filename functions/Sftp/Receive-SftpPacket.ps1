function Receive-SftpPacket {
    <#
    .SYNOPSIS
        Receives an SFTP packet (internal).

    .PARAMETER Sftp
        SFTP session.

    .OUTPUTS
        System.Byte[] (type and data).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp)
    $aLength = Read-SshChannelBytes $Sftp.Session $Sftp.Channel 4 $Sftp.TimeoutMs
    $iLength = ([int]$aLength[0] -shl 24) -bor ([int]$aLength[1] -shl 16) -bor ([int]$aLength[2] -shl 8) -bor [int]$aLength[3]
    if ($iLength -le 0 -or $iLength -gt 1048576) { throw "Invalid SFTP packet length ($iLength)." }
    return ,(Read-SshChannelBytes $Sftp.Session $Sftp.Channel $iLength $Sftp.TimeoutMs)
}

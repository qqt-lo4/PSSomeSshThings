function Send-SftpPacket {
    <#
    .SYNOPSIS
        Sends an SFTP packet (32-bit length + payload) (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Payload
        Packet type and data.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [byte[]]$Payload)
    $oWriter = New-SshWriter
    Write-SshString $oWriter $Payload
    Send-SshChannelData $Sftp.Session $Sftp.Channel $oWriter.ToArray() $Sftp.TimeoutMs
}

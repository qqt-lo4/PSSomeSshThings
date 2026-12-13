function Invoke-SftpRequest {
    <#
    .SYNOPSIS
        Sends an SFTP request and waits for its answer (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Request
        Request (New-SftpRequest).

    .OUTPUTS
        System.Byte[] (answer).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, $Request)
    Send-SftpPacket $Sftp $Request.Writer.ToArray()
    return ,(Wait-SftpResponse $Sftp $Request.Id)
}

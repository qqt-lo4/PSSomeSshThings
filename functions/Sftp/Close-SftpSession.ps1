function Close-SftpSession {
    <#
    .SYNOPSIS
        Closes an SFTP session (the SSH session stays open).

    .PARAMETER Sftp
        SFTP session.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline)]
        [object]$Sftp
    )
    process { Close-SshChannel $Sftp.Session $Sftp.Channel 2000 }
}

function Close-SftpHandle {
    <#
    .SYNOPSIS
        Closes a file or folder handle (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Handle
        Handle.

    .PARAMETER Context
        Description, for the message.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [byte[]]$Handle, [string]$Context)
    $oRequest = New-SftpRequest $Sftp 4
    Write-SshString $oRequest.Writer $Handle
    Assert-SftpOk (Invoke-SftpRequest $Sftp $oRequest) "closing $Context"
}

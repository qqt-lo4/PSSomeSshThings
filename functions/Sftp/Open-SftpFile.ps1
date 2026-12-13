function Open-SftpFile {
    <#
    .SYNOPSIS
        Opens a remote file and returns its handle (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Absolute remote path.

    .PARAMETER Flags
        SFTP open flags (READ 1, WRITE 2, APPEND 4, CREAT 8, TRUNC 16, EXCL 32).

    .OUTPUTS
        System.Byte[] (handle).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [string]$Path, [int]$Flags)
    $oRequest = New-SftpRequest $Sftp 3
    Write-SshString $oRequest.Writer $Path $Sftp.Session.Encoding
    Write-SshUInt32 $oRequest.Writer $Flags
    Write-SftpAttributes $oRequest.Writer $null
    return ,(Get-SftpHandle (Invoke-SftpRequest $Sftp $oRequest) "opening '$Path'")
}

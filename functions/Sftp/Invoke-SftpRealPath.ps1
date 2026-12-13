function Invoke-SftpRealPath {
    <#
    .SYNOPSIS
        Asks the server for the canonical absolute form of a path (REALPATH) (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Path.

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [string]$Path)
    $oRequest = New-SftpRequest $Sftp 16
    Write-SshString $oRequest.Writer $Path $Sftp.Session.Encoding
    $aResponse = Invoke-SftpRequest $Sftp $oRequest
    if ($aResponse[0] -ne 104) { Assert-SftpOk $aResponse "resolving '$Path'" }
    $oReader = New-SshReader $aResponse 5
    $null = Read-SshUInt32 $oReader
    return (Read-SshText $oReader $Sftp.Session.Encoding)
}

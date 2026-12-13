function Get-SftpAttributesInternal {
    <#
    .SYNOPSIS
        Reads the attributes of a remote path (STAT, or LSTAT to not follow links) (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Absolute remote path.

    .PARAMETER NoFollow
        Do not follow a symbolic link.

    .OUTPUTS
        Hashtable, or $null when the path does not exist.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [string]$Path, [bool]$NoFollow)
    $oRequest = New-SftpRequest $Sftp $(if ($NoFollow) { 7 } else { 17 })
    Write-SshString $oRequest.Writer $Path $Sftp.Session.Encoding
    $aResponse = Invoke-SftpRequest $Sftp $oRequest
    if ($aResponse[0] -eq 105) { return (Read-SftpAttributes (New-SshReader $aResponse 5)) }
    $oStatus = Get-SftpStatus $aResponse
    if ($null -ne $oStatus -and $oStatus.Code -eq 2) { return $null }
    Assert-SftpOk $aResponse "reading the attributes of '$Path'"
}

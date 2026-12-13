function Invoke-SftpPathRequest {
    <#
    .SYNOPSIS
        Sends a request made of one or two paths (and attributes) and checks the STATUS (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Type
        Request type (REMOVE 13, MKDIR 14, RMDIR 15, SETSTAT 9, RENAME 18).

    .PARAMETER Paths
        Paths.

    .PARAMETER Attributes
        Attributes to write after the paths, or $null.

    .PARAMETER WithAttributes
        Write attributes (empty when $null) after the paths.

    .PARAMETER Context
        Description, for the message.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [int]$Type, [string[]]$Paths, [hashtable]$Attributes, [bool]$WithAttributes, [string]$Context)
    $oRequest = New-SftpRequest $Sftp $Type
    foreach ($sPath in $Paths) { Write-SshString $oRequest.Writer $sPath $Sftp.Session.Encoding }
    if ($WithAttributes) { Write-SftpAttributes $oRequest.Writer $Attributes }
    Assert-SftpOk (Invoke-SftpRequest $Sftp $oRequest) $Context
}

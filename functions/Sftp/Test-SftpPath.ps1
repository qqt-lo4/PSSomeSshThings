function Test-SftpPath {
    <#
    .SYNOPSIS
        Tells whether a remote path exists.

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote path.

    .OUTPUTS
        System.Boolean

    .EXAMPLE
        if (-not (Test-SftpPath $sf /backup)) { New-SftpDirectory $sf /backup }

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string]$Path
    )
    return ($null -ne (Get-SftpAttributesInternal $Sftp (Resolve-SftpPath $Sftp $Path) $false))
}

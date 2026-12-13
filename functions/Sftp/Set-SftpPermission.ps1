function Set-SftpPermission {
    <#
    .SYNOPSIS
        Changes the permissions (chmod) of a remote item.

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote item.

    .PARAMETER Permission
        Octal permissions (e.g. 755, 0640).

    .EXAMPLE
        Set-SftpPermission $sf /opt/script.sh 755

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string]$Path,
        [Parameter(Mandatory, Position = 2)][ValidatePattern('^[0-7]{3,4}$')][string]$Permission
    )
    $sFull = Resolve-SftpPath $Sftp $Path
    Invoke-SftpPathRequest $Sftp 9 @($sFull) @{ Permissions = [Convert]::ToInt32($Permission, 8) } $true "chmod of '$sFull'"
}

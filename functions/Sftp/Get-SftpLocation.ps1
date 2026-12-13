function Get-SftpLocation {
    <#
    .SYNOPSIS
        Returns the current remote folder of an SFTP session.

    .PARAMETER Sftp
        SFTP session.

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param([Parameter(Mandatory, Position = 0)][object]$Sftp)
    return $Sftp.Location
}

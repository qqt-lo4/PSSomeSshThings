function Set-SftpLocation {
    <#
    .SYNOPSIS
        Changes the current remote folder of an SFTP session (relative paths are resolved from it).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote folder.

    .EXAMPLE
        Set-SftpLocation $sf /var/log

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string]$Path
    )
    $sReal = Invoke-SftpRealPath $Sftp (Resolve-SftpPath $Sftp $Path)
    $hAttributes = Get-SftpAttributesInternal $Sftp $sReal $false
    if ($null -eq $hAttributes -or -not (ConvertTo-SftpItem $sReal $hAttributes $null).IsDirectory) { throw "SFTP: '$sReal' is not a folder." }
    $Sftp.Location = $sReal
}

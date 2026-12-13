function Get-SftpItem {
    <#
    .SYNOPSIS
        Returns the description of a remote file or folder.

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote path.

    .PARAMETER NoFollow
        Describe a symbolic link itself rather than its target.

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.SftpItem).

    .EXAMPLE
        Get-SftpItem $sf /etc/hosts

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string]$Path,
        [switch]$NoFollow
    )
    $sFull = Resolve-SftpPath $Sftp $Path
    $hAttributes = Get-SftpAttributesInternal $Sftp $sFull ([bool]$NoFollow)
    if ($null -eq $hAttributes) { throw "SFTP: '$sFull' does not exist." }
    return (ConvertTo-SftpItem $sFull $hAttributes $null)
}

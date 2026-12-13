function Remove-SftpItem {
    <#
    .SYNOPSIS
        Deletes remote files or folders (wildcards accepted; -Recurse for non-empty folders).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote paths.

    .PARAMETER Recurse
        Delete the content of the folders too.

    .EXAMPLE
        Remove-SftpItem $sf /tmp/old_*.log

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding(SupportsShouldProcess)]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1, ValueFromPipelineByPropertyName)][Alias("FullName")][string[]]$Path,
        [switch]$Recurse
    )
    process {
        foreach ($sPath in $Path) {
            foreach ($oItem in (Resolve-SftpItem $Sftp $sPath)) {
                if ($PSCmdlet.ShouldProcess($oItem.FullName, "Delete")) { Remove-SftpItemTree $Sftp $oItem ([bool]$Recurse) }
            }
        }
    }
}

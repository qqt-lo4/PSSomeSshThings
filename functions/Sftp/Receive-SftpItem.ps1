function Receive-SftpItem {
    <#
    .SYNOPSIS
        Downloads remote files or folders with SFTP (wildcards accepted, pipeline from Get-SftpChildItem).

    .DESCRIPTION
        Several read requests are kept in flight for the throughput. When Destination is an existing
        local folder, the items go into it. An existing local file is only replaced with -Force.

    .PARAMETER Sftp
        SFTP session (New-SftpSession).

    .PARAMETER Path
        Remote files or folders.

    .PARAMETER Destination
        Local folder or file (current folder by default).

    .PARAMETER Recurse
        Download folders and their content.

    .PARAMETER Force
        Replace existing local files.

    .PARAMETER PreserveTimestamp
        Copy the modification time.

    .PARAMETER PassThru
        Return the local files written.

    .OUTPUTS
        System.IO.FileInfo with -PassThru.

    .EXAMPLE
        Get-SftpChildItem $sf /var/log -Filter *.gz | Receive-SftpItem $sf -Destination .\archives

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1, ValueFromPipelineByPropertyName)][Alias("FullName")][string[]]$Path,
        [Parameter(Position = 2)][string]$Destination = ".",
        [switch]$Recurse,
        [switch]$Force,
        [switch]$PreserveTimestamp,
        [switch]$PassThru
    )
    process {
        $sTarget = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
        $bTargetIsFolder = Test-Path -LiteralPath $sTarget -PathType Container
        foreach ($sPath in $Path) {
            $aItems = @(Resolve-SftpItem $Sftp $sPath)
            if ($aItems.Count -gt 1 -and -not $bTargetIsFolder) { throw "'$sTarget' must be an existing folder to receive several items." }
            foreach ($oItem in $aItems) {
                $sLocal = if ($bTargetIsFolder) { Join-Path $sTarget $oItem.Name } else { $sTarget }
                Receive-SftpItemTree $Sftp $oItem $sLocal ([bool]$Recurse) ([bool]$Force) ([bool]$PreserveTimestamp) ([bool]$PassThru)
            }
        }
    }
}

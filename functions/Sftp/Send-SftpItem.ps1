function Send-SftpItem {
    <#
    .SYNOPSIS
        Uploads local files or folders to the server with SFTP.

    .DESCRIPTION
        Several write requests are kept in flight for the throughput. When Destination is an existing
        remote folder, the items go into it. An existing remote file is only replaced with -Force.

    .PARAMETER Sftp
        SFTP session (New-SftpSession).

    .PARAMETER Path
        Local files or folders (wildcards accepted).

    .PARAMETER Destination
        Remote folder or file (current remote folder by default).

    .PARAMETER Recurse
        Upload folders and their content.

    .PARAMETER Force
        Replace existing remote files.

    .PARAMETER PreserveTimestamp
        Copy the modification time.

    .PARAMETER PassThru
        Return the remote items written.

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.SftpItem) with -PassThru.

    .EXAMPLE
        Send-SftpItem $sf .\report.pdf /home/admin/

    .EXAMPLE
        Send-SftpItem $sf .\site /var/www/site -Recurse -Force

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string[]]$Path,
        [Parameter(Position = 2)][string]$Destination = ".",
        [switch]$Recurse,
        [switch]$Force,
        [switch]$PreserveTimestamp,
        [switch]$PassThru
    )
    $sTarget = Resolve-SftpPath $Sftp $Destination
    $hTarget = Get-SftpAttributesInternal $Sftp $sTarget $false
    $bTargetIsFolder = $null -ne $hTarget -and (ConvertTo-SftpItem $sTarget $hTarget $null).IsDirectory
    $aItems = @(foreach ($sPath in $Path) { Get-Item -Path $sPath -Force -ErrorAction Stop })
    if ($aItems.Count -gt 1 -and -not $bTargetIsFolder) { throw "SFTP: '$sTarget' must be an existing folder to receive several items." }
    foreach ($oItem in $aItems) {
        $sRemote = if ($bTargetIsFolder) { Join-SftpPath $sTarget $oItem.Name } else { $sTarget }
        Send-SftpItemTree $Sftp $oItem $sRemote ([bool]$Recurse) ([bool]$Force) ([bool]$PreserveTimestamp) ([bool]$PassThru)
    }
}

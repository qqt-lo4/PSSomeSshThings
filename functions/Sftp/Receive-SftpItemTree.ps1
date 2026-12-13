function Receive-SftpItemTree {
    <#
    .SYNOPSIS
        Downloads a remote file or folder tree (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Item
        Remote item.

    .PARAMETER LocalPath
        Local path of the item.

    .PARAMETER Recurse
        Download folder content.

    .PARAMETER Force
        Replace existing files.

    .PARAMETER PreserveTimestamp
        Copy the modification time.

    .PARAMETER PassThru
        Return the local files.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, $Item, [string]$LocalPath, [bool]$Recurse, [bool]$Force, [bool]$PreserveTimestamp, [bool]$PassThru)
    if ($Item.IsDirectory) {
        if (-not $Recurse) { throw "SFTP: '$($Item.FullName)' is a folder: use -Recurse." }
        New-Item -ItemType Directory -Path $LocalPath -Force | Out-Null
        foreach ($oChild in (Get-SftpDirectoryEntry $Sftp $Item.FullName)) {
            Receive-SftpItemTree $Sftp $oChild (Join-Path $LocalPath $oChild.Name) $Recurse $Force $PreserveTimestamp $PassThru
        }
        return
    }
    if ((Test-Path -LiteralPath $LocalPath) -and -not $Force) { throw "'$LocalPath' already exists (use -Force)." }
    $oStream = [System.IO.File]::Create($LocalPath)
    try {
        $sActivity = if ($Item.Length -gt 1048576) { "SFTP download" } else { "" }
        Receive-SftpStream $Sftp $Item.FullName $oStream $sActivity
    } finally {
        $oStream.Dispose()
    }
    if ($PreserveTimestamp -and $Item.LastWriteTime) { [System.IO.File]::SetLastWriteTime($LocalPath, $Item.LastWriteTime) }
    if ($PassThru) { Get-Item -LiteralPath $LocalPath }
}

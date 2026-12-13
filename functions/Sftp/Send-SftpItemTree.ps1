function Send-SftpItemTree {
    <#
    .SYNOPSIS
        Uploads a local file or folder tree (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Item
        Local file or folder.

    .PARAMETER RemotePath
        Remote path of the item.

    .PARAMETER Recurse
        Upload folder content.

    .PARAMETER Force
        Replace existing files.

    .PARAMETER PreserveTimestamp
        Copy the modification time.

    .PARAMETER PassThru
        Return the remote items.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, $Item, [string]$RemotePath, [bool]$Recurse, [bool]$Force, [bool]$PreserveTimestamp, [bool]$PassThru)
    if ($Item -is [System.IO.DirectoryInfo]) {
        if (-not $Recurse) { throw "'$($Item.FullName)' is a folder: use -Recurse." }
        $hExisting = Get-SftpAttributesInternal $Sftp $RemotePath $false
        if ($null -eq $hExisting) { Invoke-SftpPathRequest $Sftp 14 @($RemotePath) $null $true "creating the folder '$RemotePath'" }
        elseif (-not (ConvertTo-SftpItem $RemotePath $hExisting $null).IsDirectory) { throw "SFTP: '$RemotePath' exists and is not a folder." }
        foreach ($oChild in $Item.GetFileSystemInfos()) {
            Send-SftpItemTree $Sftp $oChild (Join-SftpPath $RemotePath $oChild.Name) $Recurse $Force $PreserveTimestamp $PassThru
        }
    } else {
        if (-not $Force -and $null -ne (Get-SftpAttributesInternal $Sftp $RemotePath $false)) { throw "SFTP: '$RemotePath' already exists (use -Force)." }
        $oStream = [System.IO.File]::OpenRead($Item.FullName)
        try {
            $sActivity = if ($Item.Length -gt 1048576) { "SFTP upload" } else { "" }
            Send-SftpStream $Sftp $oStream $RemotePath $false $sActivity
        } finally {
            $oStream.Dispose()
        }
    }
    if ($PreserveTimestamp) {
        $lTime = ConvertTo-SshUnixTime $Item.LastWriteTimeUtc
        Invoke-SftpPathRequest $Sftp 9 @($RemotePath) @{ ModifyTime = $lTime; AccessTime = (ConvertTo-SshUnixTime $Item.LastAccessTimeUtc) } $true "setting the times of '$RemotePath'"
    }
    if ($PassThru -and $Item -isnot [System.IO.DirectoryInfo]) { Get-SftpItem $Sftp $RemotePath }
}

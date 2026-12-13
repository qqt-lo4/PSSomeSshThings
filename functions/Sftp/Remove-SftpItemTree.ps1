function Remove-SftpItemTree {
    <#
    .SYNOPSIS
        Deletes a remote item, and the content of a folder with Recurse (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Item
        Item (PSSomeSshThings.SftpItem).

    .PARAMETER Recurse
        Delete the content of a folder.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, $Item, [bool]$Recurse)
    if ($Item.IsDirectory -and -not $Item.IsLink) {
        $aChildren = @(Get-SftpDirectoryEntry $Sftp $Item.FullName)
        if ($aChildren.Count -gt 0 -and -not $Recurse) { throw "SFTP: the folder '$($Item.FullName)' is not empty (use -Recurse)." }
        foreach ($oChild in $aChildren) { Remove-SftpItemTree $Sftp $oChild $Recurse }
        Invoke-SftpPathRequest $Sftp 15 @($Item.FullName) $null $false "deleting the folder '$($Item.FullName)'"
    } else {
        Invoke-SftpPathRequest $Sftp 13 @($Item.FullName) $null $false "deleting '$($Item.FullName)'"
    }
}

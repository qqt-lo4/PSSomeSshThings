function Get-SftpChildItem {
    <#
    .SYNOPSIS
        Lists a remote folder (wildcards accepted in the last part of the path).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote folder or pattern (current folder by default).

    .PARAMETER Filter
        Name pattern (e.g. *.log).

    .PARAMETER Recurse
        Include the sub-folders.

    .PARAMETER Directory
        Folders only.

    .PARAMETER File
        Files only.

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.SftpItem): Name, FullName, IsDirectory, Length, Mode,
        Permissions, LastWriteTime...

    .EXAMPLE
        Get-SftpChildItem $sf /etc -Filter *.conf

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Position = 1)][string]$Path,
        [string]$Filter,
        [switch]$Recurse,
        [switch]$Directory,
        [switch]$File
    )
    $aRoots = @(Resolve-SftpItem $Sftp $Path)
    $aFolders = New-Object System.Collections.Generic.Queue[object]
    foreach ($oRoot in $aRoots) {
        if ($oRoot.IsDirectory -and -not ([System.Management.Automation.WildcardPattern]::ContainsWildcardCharacters($Path))) { $aFolders.Enqueue($oRoot) }
        else {
            if ((-not $Filter -or $oRoot.Name -like $Filter) -and -not ($Directory -and -not $oRoot.IsDirectory) -and -not ($File -and $oRoot.IsDirectory)) { $oRoot }
            if ($Recurse -and $oRoot.IsDirectory -and -not $oRoot.IsLink) { $aFolders.Enqueue($oRoot) }
        }
    }
    while ($aFolders.Count -gt 0) {
        $oFolder = $aFolders.Dequeue()
        foreach ($oItem in (Get-SftpDirectoryEntry $Sftp $oFolder.FullName)) {
            if ((-not $Filter -or $oItem.Name -like $Filter) -and -not ($Directory -and -not $oItem.IsDirectory) -and -not ($File -and $oItem.IsDirectory)) { $oItem }
            if ($Recurse -and $oItem.IsDirectory -and -not $oItem.IsLink) { $aFolders.Enqueue($oItem) }
        }
    }
}

function Resolve-SftpItem {
    <#
    .SYNOPSIS
        Returns the remote items designated by a path, with wildcards in its last part (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote path.

    .OUTPUTS
        PSCustomObject[] (PSSomeSshThings.SftpItem).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [string]$Path)
    $sFull = Resolve-SftpPath $Sftp $Path
    $iLeaf = $sFull.LastIndexOf("/")
    $sLeaf = $sFull.Substring($iLeaf + 1)
    if ([System.Management.Automation.WildcardPattern]::ContainsWildcardCharacters($sLeaf)) {
        $sParent = if ($iLeaf -le 0) { "/" } else { $sFull.Substring(0, $iLeaf) }
        $aMatches = @(Get-SftpDirectoryEntry $Sftp $sParent | Where-Object { $_.Name -like $sLeaf })
        if ($aMatches.Count -eq 0) { throw "SFTP: no item matches '$sFull'." }
        return $aMatches
    }
    $hAttributes = Get-SftpAttributesInternal $Sftp $sFull $false
    if ($null -eq $hAttributes) { throw "SFTP: '$sFull' does not exist." }
    return (ConvertTo-SftpItem $sFull $hAttributes $null)
}

function New-SftpDirectory {
    <#
    .SYNOPSIS
        Creates a remote folder; with -Force, also the missing parent folders (an existing folder is fine).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote folder.

    .PARAMETER Force
        Create the parents and accept an existing folder.

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.SftpItem).

    .EXAMPLE
        New-SftpDirectory $sf /backup/2026/12 -Force

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string]$Path,
        [switch]$Force
    )
    $sFull = Resolve-SftpPath $Sftp $Path
    if (-not $Force) {
        Invoke-SftpPathRequest $Sftp 14 @($sFull) $null $true "creating the folder '$sFull'"
    } else {
        $sCurrent = if ($sFull.StartsWith("/")) { "" } else { $null }
        foreach ($sPart in ($sFull -split "/" | Where-Object { $_ })) {
            $sCurrent = if ($null -eq $sCurrent) { $sPart } else { "$sCurrent/$sPart" }
            $hAttributes = Get-SftpAttributesInternal $Sftp $sCurrent $false
            if ($null -eq $hAttributes) { Invoke-SftpPathRequest $Sftp 14 @($sCurrent) $null $true "creating the folder '$sCurrent'" }
            elseif (-not (ConvertTo-SftpItem $sCurrent $hAttributes $null).IsDirectory) { throw "SFTP: '$sCurrent' exists and is not a folder." }
        }
    }
    return (Get-SftpItem $Sftp $sFull)
}

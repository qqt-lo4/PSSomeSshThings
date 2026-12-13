function Read-SshNameList {
    <#
    .SYNOPSIS
        Reads a name-list from an SSH message (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .OUTPUTS
        System.String[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader)
    $sText = Read-SshText $Reader ([System.Text.Encoding]::ASCII)
    if (-not $sText) { return ,([string[]]@()) }
    return ,([string[]]($sText -split ","))
}

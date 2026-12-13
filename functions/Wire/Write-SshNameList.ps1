function Write-SshNameList {
    <#
    .SYNOPSIS
        Appends a name-list (comma separated names) to an SSH message (internal).

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Names
        The names.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [string[]]$Names)
    Write-SshString $Writer (($Names | Where-Object { $_ }) -join ",") ([System.Text.Encoding]::ASCII)
}

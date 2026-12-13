function Join-SftpPath {
    <#
    .SYNOPSIS
        Joins two parts of a remote path with "/" (internal).

    .PARAMETER Parent
        Folder.

    .PARAMETER Child
        Name.

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string]$Parent, [string]$Child)
    if (-not $Parent) { return $Child }
    return ($Parent.TrimEnd("/") + "/" + $Child.TrimStart("/"))
}

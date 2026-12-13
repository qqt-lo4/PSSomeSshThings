function Read-SshBoolean {
    <#
    .SYNOPSIS
        Reads a boolean from an SSH message (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .OUTPUTS
        System.Boolean

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader)
    return ((Read-SshByte $Reader) -ne 0)
}

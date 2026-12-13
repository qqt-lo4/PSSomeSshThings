function Write-SshBoolean {
    <#
    .SYNOPSIS
        Appends a boolean (one byte, 0 or 1) to an SSH message (internal).

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Value
        The boolean.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [bool]$Value)
    $Writer.WriteByte([byte]$(if ($Value) { 1 } else { 0 }))
}

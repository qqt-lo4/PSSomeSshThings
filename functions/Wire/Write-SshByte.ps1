function Write-SshByte {
    <#
    .SYNOPSIS
        Appends a byte to an SSH message (internal).

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Value
        The byte.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [int]$Value)
    $Writer.WriteByte([byte]($Value -band 0xFF))
}

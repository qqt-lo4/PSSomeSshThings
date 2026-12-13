function Write-SshUInt32 {
    <#
    .SYNOPSIS
        Appends a 32-bit unsigned integer (big-endian) to an SSH message (internal).

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Value
        The integer (0 to 4294967295).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [long]$Value)
    $Writer.WriteByte([byte](($Value -shr 24) -band 0xFF))
    $Writer.WriteByte([byte](($Value -shr 16) -band 0xFF))
    $Writer.WriteByte([byte](($Value -shr 8) -band 0xFF))
    $Writer.WriteByte([byte]($Value -band 0xFF))
}

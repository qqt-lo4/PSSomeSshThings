function Write-SshUInt64 {
    <#
    .SYNOPSIS
        Appends a 64-bit unsigned integer (big-endian) to an SSH message (internal).

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Value
        The integer (0 or more).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [long]$Value)
    Write-SshUInt32 $Writer ([long]([Math]::Floor($Value / 4294967296)))
    Write-SshUInt32 $Writer ($Value % 4294967296)
}

function Read-SshBytes {
    <#
    .SYNOPSIS
        Reads an SSH string as bytes (32-bit length + bytes), or a fixed number of raw bytes (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .PARAMETER Count
        Read this many raw bytes instead of a length-prefixed string.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader, [int]$Count = -1)
    $iLength = if ($Count -ge 0) { $Count } else { [int](Read-SshUInt32 $Reader) }
    $iPos = $Reader.Position
    if ($iLength -lt 0 -or $iPos + $iLength -gt $Reader.Data.Length) { throw "SSH message truncated (string of $iLength bytes at $iPos)." }
    $aBytes = New-Object byte[] $iLength
    if ($iLength -gt 0) { [Array]::Copy($Reader.Data, $iPos, $aBytes, 0, $iLength) }
    $Reader.Position = $iPos + $iLength
    return ,$aBytes
}

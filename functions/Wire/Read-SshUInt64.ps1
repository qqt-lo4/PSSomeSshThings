function Read-SshUInt64 {
    <#
    .SYNOPSIS
        Reads a 64-bit unsigned integer (big-endian) from an SSH message (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .OUTPUTS
        System.Int64 (values above 2^63-1 are not expected in practice).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader)
    $iHigh = Read-SshUInt32 $Reader
    $iLow = Read-SshUInt32 $Reader
    return ([long]$iHigh * 4294967296 + $iLow)
}

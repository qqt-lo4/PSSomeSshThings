function Read-SshUInt32 {
    <#
    .SYNOPSIS
        Reads a 32-bit unsigned integer (big-endian) from an SSH message (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .OUTPUTS
        System.Int64

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader)
    $iPos = $Reader.Position
    $aData = $Reader.Data
    if ($iPos + 4 -gt $aData.Length) { throw "SSH message truncated (uint32 expected at $iPos)." }
    $Reader.Position = $iPos + 4
    return (([long]$aData[$iPos] -shl 24) -bor ([long]$aData[$iPos + 1] -shl 16) -bor ([long]$aData[$iPos + 2] -shl 8) -bor [long]$aData[$iPos + 3])
}

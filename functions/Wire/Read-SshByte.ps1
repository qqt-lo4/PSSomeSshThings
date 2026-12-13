function Read-SshByte {
    <#
    .SYNOPSIS
        Reads a byte from an SSH message (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .OUTPUTS
        System.Int32

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader)
    if ($Reader.Position -ge $Reader.Data.Length) { throw "SSH message truncated (byte expected at $($Reader.Position))." }
    $iValue = [int]$Reader.Data[$Reader.Position]
    $Reader.Position++
    return $iValue
}

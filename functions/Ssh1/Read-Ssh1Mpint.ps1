function Read-Ssh1Mpint {
    <#
    .SYNOPSIS
        Reads an SSH-1 multiple precision integer: 16-bit bit count, then the bytes (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .OUTPUTS
        System.Numerics.BigInteger

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader)
    $aSize = Read-SshBytes $Reader 2
    $iBits = ([int]$aSize[0] -shl 8) -bor [int]$aSize[1]
    $aBytes = Read-SshBytes $Reader ([int][Math]::Floor(($iBits + 7) / 8))
    return (ConvertTo-CryptoBigInteger $aBytes)
}

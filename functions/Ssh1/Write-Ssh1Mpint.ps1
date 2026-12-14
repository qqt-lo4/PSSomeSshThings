function Write-Ssh1Mpint {
    <#
    .SYNOPSIS
        Appends an SSH-1 multiple precision integer: 16-bit bit count, then the bytes (internal).

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Value
        The integer (0 or more).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [System.Numerics.BigInteger]$Value)
    $iBits = Get-CryptoBitLength $Value
    $Writer.WriteByte([byte](($iBits -shr 8) -band 0xFF))
    $Writer.WriteByte([byte]($iBits -band 0xFF))
    if ($iBits -gt 0) { Write-SshRaw $Writer (ConvertFrom-CryptoBigInteger $Value ([int][Math]::Floor(($iBits + 7) / 8))) }
}

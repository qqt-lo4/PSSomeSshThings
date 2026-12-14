function Get-Ssh1Crc32 {
    <#
    .SYNOPSIS
        Computes the CRC-32 that checks the integrity of SSH-1 packets (internal).

    .DESCRIPTION
        Polynomial 0xEDB88320 (reflected), initial value 0 and no final inversion, as in the SSH-1
        reference implementation: it is not the CRC-32 of zlib / ZIP, which starts from 0xFFFFFFFF
        and inverts the result.

    .PARAMETER Data
        Bytes.

    .PARAMETER Offset
        First byte.

    .PARAMETER Count
        Number of bytes.

    .OUTPUTS
        System.Int64 (0 to 4294967295).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([byte[]]$Data, [int]$Offset, [int]$Count)
    $aTable = $script:Ssh1CrcTable
    $iCrc = [long]0
    $iEnd = $Offset + $Count
    for ($i = $Offset; $i -lt $iEnd; $i++) {
        $iCrc = $aTable[($iCrc -bxor $Data[$i]) -band 0xFF] -bxor ($iCrc -shr 8)
    }
    return $iCrc
}

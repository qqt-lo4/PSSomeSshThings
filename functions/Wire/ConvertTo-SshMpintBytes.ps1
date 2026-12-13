function ConvertTo-SshMpintBytes {
    <#
    .SYNOPSIS
        Returns the mpint encoding of an integer, without length prefix (internal).

    .PARAMETER Value
        The integer.

    .OUTPUTS
        System.Byte[] (empty for zero).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([System.Numerics.BigInteger]$Value)
    if ($Value.IsZero) { return ,(New-Object byte[] 0) }
    $aBytes = $Value.ToByteArray()
    [Array]::Reverse($aBytes)
    return ,$aBytes
}

function Write-SshMpint {
    <#
    .SYNOPSIS
        Appends a multiple precision integer (mpint, RFC 4251) to an SSH message (internal).

    .DESCRIPTION
        Two's complement big-endian, minimal length; a positive number whose top bit is set gets a
        leading zero byte.

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Value
        The integer.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [System.Numerics.BigInteger]$Value)
    Write-SshString $Writer (ConvertTo-SshMpintBytes $Value)
}

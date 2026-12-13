function Read-SshMpint {
    <#
    .SYNOPSIS
        Reads a multiple precision integer (mpint) from an SSH message (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .OUTPUTS
        System.Numerics.BigInteger

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader)
    $aBytes = Read-SshBytes $Reader
    if ($aBytes.Length -eq 0) { return [bigint]::Zero }
    [Array]::Reverse($aBytes)
    return (New-Object System.Numerics.BigInteger (,$aBytes))
}

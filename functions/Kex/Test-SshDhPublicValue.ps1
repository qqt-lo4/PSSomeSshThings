function Test-SshDhPublicValue {
    <#
    .SYNOPSIS
        Checks that a Diffie-Hellman public value is in [2, p-2] (internal).

    .PARAMETER Value
        The value (e or f).

    .PARAMETER Prime
        Group prime p.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([System.Numerics.BigInteger]$Value, [System.Numerics.BigInteger]$Prime)
    if ($Value -le 1 -or $Value -ge ($Prime - 1)) { throw "Invalid Diffie-Hellman value received from the server." }
}

function New-SshDhPrivateExponent {
    <#
    .SYNOPSIS
        Draws a Diffie-Hellman private exponent and computes e = g^x mod p (internal).

    .DESCRIPTION
        512 random bits (twice the 256-bit security level of the strongest hashes), reduced below
        the group order.

    .PARAMETER Prime
        Group prime p.

    .PARAMETER Generator
        Generator g.

    .OUTPUTS
        PSCustomObject: X, E.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([System.Numerics.BigInteger]$Prime, [System.Numerics.BigInteger]$Generator)
    $iBits = [Math]::Min(512, (Get-CryptoBitLength $Prime) - 2)
    $oX = [bigint]::Remainder((ConvertTo-CryptoBigInteger (Get-CryptoRandomBytes ([int]($iBits / 8)))), $Prime - 2) + 2
    return [pscustomobject]@{ X = $oX; E = [bigint]::ModPow($Generator, $oX, $Prime) }
}

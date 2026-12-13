function Get-SshMacValue {
    <#
    .SYNOPSIS
        Computes the MAC of a packet: HMAC(sequence number || data) (internal).

    .PARAMETER Mac
        MAC state (Hmac, Length, Etm).

    .PARAMETER Sequence
        Packet sequence number.

    .PARAMETER Data
        Data covered by the MAC.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Mac, [long]$Sequence, [byte[]]$Data)
    $aSeq = [byte[]]@((($Sequence -shr 24) -band 0xFF), (($Sequence -shr 16) -band 0xFF), (($Sequence -shr 8) -band 0xFF), ($Sequence -band 0xFF))
    $oHmac = $Mac.Hmac
    $null = $oHmac.TransformBlock($aSeq, 0, 4, $null, 0)
    $null = $oHmac.TransformFinalBlock($Data, 0, $Data.Length)
    return ,$oHmac.Hash
}

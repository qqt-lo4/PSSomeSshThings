function Send-SshPacket {
    <#
    .SYNOPSIS
        Sends one SSH binary packet (RFC 4253 section 6) (internal).

    .DESCRIPTION
        Adds the random padding, encrypts and appends the MAC according to the keys in use
        (encrypt-and-MAC, or encrypt-then-MAC for the "-etm@openssh.com" algorithms).

    .PARAMETER Session
        SSH session.

    .PARAMETER Payload
        Message bytes.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [byte[]]$Payload)
    # Hot path: the packet is built, encrypted and authenticated in one array with .NET calls
    $iBlock = $Session.SendBlockSize
    $oMac = $Session.SendMac
    $oCipher = $Session.SendCipher
    $iMacLength = if ($null -ne $oCipher -and $null -ne $oMac) { [int]$oMac.Length } else { 0 }
    $bEtm = ($iMacLength -gt 0 -and $oMac.Etm)
    # Length covered by the block alignment: with EtM the 4-byte length field is left out
    $iCovered = if ($bEtm) { 1 + $Payload.Length } else { 5 + $Payload.Length }
    $iPad = $iBlock - ($iCovered % $iBlock)
    if ($iPad -lt 4) { $iPad += $iBlock }
    $iPacketLength = 1 + $Payload.Length + $iPad
    $iClear = 4 + $iPacketLength
    $aWire = New-Object byte[] ($iClear + $iMacLength)
    $aWire[0] = [byte](($iPacketLength -shr 24) -band 0xFF); $aWire[1] = [byte](($iPacketLength -shr 16) -band 0xFF)
    $aWire[2] = [byte](($iPacketLength -shr 8) -band 0xFF);  $aWire[3] = [byte]($iPacketLength -band 0xFF)
    $aWire[4] = [byte]$iPad
    [System.Buffer]::BlockCopy($Payload, 0, $aWire, 5, $Payload.Length)
    $aPadding = New-Object byte[] $iPad
    $script:SshRng.GetBytes($aPadding)
    [System.Buffer]::BlockCopy($aPadding, 0, $aWire, 5 + $Payload.Length, $iPad)

    $iSeq = $Session.SendSequence
    if ($null -ne $oCipher) {
        $aSeq = [byte[]]@((($iSeq -shr 24) -band 0xFF), (($iSeq -shr 16) -band 0xFF), (($iSeq -shr 8) -band 0xFF), ($iSeq -band 0xFF))
        # Encrypt-and-MAC: MAC of the packet in clear
        if ($iMacLength -gt 0 -and -not $bEtm) {
            $null = $oMac.Hmac.TransformBlock($aSeq, 0, 4, $null, 0)
            $null = $oMac.Hmac.TransformFinalBlock($aWire, 0, $iClear)
            [System.Buffer]::BlockCopy($oMac.Hmac.Hash, 0, $aWire, $iClear, $iMacLength)
        }
        # Encryption (the length field stays in clear with EtM)
        $iFrom = if ($bEtm) { 4 } else { 0 }
        $iCount = $iClear - $iFrom
        $oCtr = $Session.SendCtrNative
        if ($null -ne $oCtr) {
            $aCipherText = $oCtr::Transform($oCipher.Transform, $oCipher.Counter, $aWire, $iFrom, $iCount)
        } elseif ($oCipher.Mode -eq "CTR") {
            $aCipherText = Invoke-CryptoCipher $oCipher (Get-CryptoSubBytes $aWire $iFrom $iCount)
        } else {
            $aCipherText = New-Object byte[] $iCount
            $null = $oCipher.Transform.TransformBlock($aWire, $iFrom, $iCount, $aCipherText, 0)
        }
        [System.Buffer]::BlockCopy($aCipherText, 0, $aWire, $iFrom, $iCount)
        # Encrypt-then-MAC: MAC of the encrypted packet
        if ($bEtm) {
            $null = $oMac.Hmac.TransformBlock($aSeq, 0, 4, $null, 0)
            $null = $oMac.Hmac.TransformFinalBlock($aWire, 0, $iClear)
            [System.Buffer]::BlockCopy($oMac.Hmac.Hash, 0, $aWire, $iClear, $iMacLength)
        }
    }
    try {
        $Session.Stream.Write($aWire, 0, $aWire.Length)
    } catch {
        $Session.Connected = $false
        throw "SSH connection to $($Session.ComputerName) lost while sending: $($_.Exception.InnerException.Message)"
    }
    $Session.SendSequence = ($iSeq + 1) -band 0xFFFFFFFFL
    $Session.BytesSinceKex += $aWire.Length
}

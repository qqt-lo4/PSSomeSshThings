function Receive-SshPacket {
    <#
    .SYNOPSIS
        Receives one SSH binary packet and returns its payload (internal).

    .DESCRIPTION
        Decrypts, checks the MAC (constant-time comparison) and removes the padding. The packet is
        taken from the receive buffer of the session (see Request-SshStreamData). Blocks until a whole
        packet has arrived (see Wait-SshData to wait with a timeout first).

    .PARAMETER Session
        SSH session.

    .OUTPUTS
        System.Byte[] (the message, first byte = message number).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    # Hot path: every packet goes through here, so the work is done with .NET calls on the receive
    # buffer of the session rather than with helper functions (a PowerShell call costs more than
    # the decryption of a small packet, above all in Windows PowerShell 5.1).
    $oCipher = $Session.ReceiveCipher
    $oMac = $Session.ReceiveMac
    $iSeq = $Session.ReceiveSequence
    $iBlock = $Session.ReceiveBlockSize
    $iMacLength = if ($null -ne $oMac) { [int]$oMac.Length } else { 0 }
    $bEtm = ($iMacLength -gt 0 -and $oMac.Etm)
    $oCtr = $Session.ReceiveCtrNative

    # Packet length: in clear without cipher or with encrypt-then-MAC, otherwise in the first block
    $aFirst = $null
    if ($null -eq $oCipher -or $bEtm) {
        if ($Session.ReceiveEnd - $Session.ReceiveStart -lt 4) { Request-SshStreamData $Session 4 }
        $aBuffer = $Session.ReceiveBuffer; $iStart = $Session.ReceiveStart
        $iLength = ([int]$aBuffer[$iStart] -shl 24) -bor ([int]$aBuffer[$iStart + 1] -shl 16) -bor ([int]$aBuffer[$iStart + 2] -shl 8) -bor [int]$aBuffer[$iStart + 3]
        if ($iLength -lt 5 -or $iLength -gt $script:SshMaxPacket + 1024 -or ($bEtm -and ($iLength % $iBlock) -ne 0)) {
            throw "Invalid SSH packet length ($iLength): protocol error or wrong server."
        }
    } else {
        if ($Session.ReceiveEnd - $Session.ReceiveStart -lt $iBlock) { Request-SshStreamData $Session $iBlock }
        $aBuffer = $Session.ReceiveBuffer; $iStart = $Session.ReceiveStart
        if ($null -ne $oCtr) {
            $aFirst = $oCtr::Transform($oCipher.Transform, $oCipher.Counter, $aBuffer, $iStart, $iBlock)
        } elseif ($oCipher.Mode -eq "CTR") {
            $aFirst = Invoke-CryptoCipher $oCipher (Get-CryptoSubBytes $aBuffer $iStart $iBlock)
        } else {
            $aFirst = New-Object byte[] $iBlock
            $null = $oCipher.Transform.TransformBlock($aBuffer, $iStart, $iBlock, $aFirst, 0)
        }
        $iLength = ([int]$aFirst[0] -shl 24) -bor ([int]$aFirst[1] -shl 16) -bor ([int]$aFirst[2] -shl 8) -bor [int]$aFirst[3]
        if ($iLength -lt 5 -or $iLength -gt $script:SshMaxPacket + 1024 -or ((4 + $iLength) % $iBlock) -ne 0) {
            throw "Invalid SSH packet length ($iLength): decryption failed or protocol error."
        }
    }

    # Whole packet and MAC in the buffer (the buffer may have been compacted or replaced)
    $iTotal = 4 + $iLength + $iMacLength
    if ($Session.ReceiveEnd - $Session.ReceiveStart -lt $iTotal) { Request-SshStreamData $Session $iTotal }
    $aBuffer = $Session.ReceiveBuffer; $iStart = $Session.ReceiveStart
    $aPacket = New-Object byte[] (4 + $iLength)
    if ($null -eq $oCipher) {
        [System.Buffer]::BlockCopy($aBuffer, $iStart, $aPacket, 0, 4 + $iLength)
    } else {
        # Encrypt-then-MAC: the MAC covers the encrypted packet, checked before decryption
        if ($bEtm) {
            $iMacOffset = $iStart
            $iMacCount = 4 + $iLength
            [System.Buffer]::BlockCopy($aBuffer, $iStart, $aPacket, 0, 4)
            $iFrom = $iStart + 4; $iTo = 4; $iCount = $iLength
        } else {
            [System.Buffer]::BlockCopy($aFirst, 0, $aPacket, 0, $iBlock)
            $iFrom = $iStart + $iBlock; $iTo = $iBlock; $iCount = 4 + $iLength - $iBlock
        }
        if ($bEtm) {
            $oHmac = $oMac.Hmac
            $aSeq = [byte[]]@((($iSeq -shr 24) -band 0xFF), (($iSeq -shr 16) -band 0xFF), (($iSeq -shr 8) -band 0xFF), ($iSeq -band 0xFF))
            $null = $oHmac.TransformBlock($aSeq, 0, 4, $null, 0)
            $null = $oHmac.TransformFinalBlock($aBuffer, $iMacOffset, $iMacCount)
            $aExpected = $oHmac.Hash
            $iMacAt = $iStart + 4 + $iLength
            $iDiff = 0
            for ($i = 0; $i -lt $iMacLength; $i++) { $iDiff = $iDiff -bor ($aExpected[$i] -bxor $aBuffer[$iMacAt + $i]) }
            if ($iDiff -ne 0) { throw "SSH packet MAC check failed: the data was altered." }
        }
        if ($iCount -gt 0) {
            if ($null -ne $oCtr) {
                $aPlain = $oCtr::Transform($oCipher.Transform, $oCipher.Counter, $aBuffer, $iFrom, $iCount)
                [System.Buffer]::BlockCopy($aPlain, 0, $aPacket, $iTo, $iCount)
            } elseif ($oCipher.Mode -eq "CTR") {
                $aPlain = Invoke-CryptoCipher $oCipher (Get-CryptoSubBytes $aBuffer $iFrom $iCount)
                [System.Buffer]::BlockCopy($aPlain, 0, $aPacket, $iTo, $iCount)
            } else {
                $null = $oCipher.Transform.TransformBlock($aBuffer, $iFrom, $iCount, $aPacket, $iTo)
            }
        }
        # Encrypt-and-MAC: the MAC covers the packet in clear
        if (-not $bEtm -and $iMacLength -gt 0) {
            $oHmac = $oMac.Hmac
            $aSeq = [byte[]]@((($iSeq -shr 24) -band 0xFF), (($iSeq -shr 16) -band 0xFF), (($iSeq -shr 8) -band 0xFF), ($iSeq -band 0xFF))
            $null = $oHmac.TransformBlock($aSeq, 0, 4, $null, 0)
            $null = $oHmac.TransformFinalBlock($aPacket, 0, $aPacket.Length)
            $aExpected = $oHmac.Hash
            $iMacAt = $iStart + 4 + $iLength
            $iDiff = 0
            for ($i = 0; $i -lt $iMacLength; $i++) { $iDiff = $iDiff -bor ($aExpected[$i] -bxor $aBuffer[$iMacAt + $i]) }
            if ($iDiff -ne 0) { throw "SSH packet MAC check failed: the data was altered." }
        }
    }
    $Session.ReceiveStart = $iStart + $iTotal
    $Session.ReceiveSequence = ($iSeq + 1) -band 0xFFFFFFFFL
    $Session.BytesSinceKex += $iTotal
    $iPad = [int]$aPacket[4]
    $iPayload = $iLength - 1 - $iPad
    if ($iPayload -lt 1) { throw "Invalid SSH packet padding." }
    $aPayload = New-Object byte[] $iPayload
    [System.Buffer]::BlockCopy($aPacket, 5, $aPayload, 0, $iPayload)
    return ,$aPayload
}

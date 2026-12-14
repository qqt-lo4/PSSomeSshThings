function Receive-Ssh1Packet {
    <#
    .SYNOPSIS
        Receives one SSH-1 binary packet and returns its message (internal).

    .DESCRIPTION
        Reads the length (in clear), the padded body, decrypts it and checks the CRC-32. Blocks until
        the whole packet has arrived (see Wait-SshData to wait with a timeout first).

    .PARAMETER Session
        SSH session (protocol 1).

    .OUTPUTS
        System.Byte[] (first byte = message type).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    if ($Session.ReceiveEnd - $Session.ReceiveStart -lt 4) { Request-SshStreamData $Session 4 }
    $aBuffer = $Session.ReceiveBuffer; $iStart = $Session.ReceiveStart
    $iLength = ([int]$aBuffer[$iStart] -shl 24) -bor ([int]$aBuffer[$iStart + 1] -shl 16) -bor ([int]$aBuffer[$iStart + 2] -shl 8) -bor [int]$aBuffer[$iStart + 3]
    if ($iLength -lt 5 -or $iLength -gt $script:SshMaxPacket) { throw "Invalid SSH-1 packet length ($iLength): protocol error or wrong server." }
    $iPad = 8 - ($iLength % 8)
    $iBody = $iPad + $iLength
    if ($Session.ReceiveEnd - $Session.ReceiveStart -lt 4 + $iBody) { Request-SshStreamData $Session (4 + $iBody) }
    $aBuffer = $Session.ReceiveBuffer; $iStart = $Session.ReceiveStart
    $oCipher = $Session.ReceiveCipher
    if ($null -eq $oCipher) {
        $aBody = New-Object byte[] $iBody
        [System.Buffer]::BlockCopy($aBuffer, $iStart + 4, $aBody, 0, $iBody)
    } else {
        $aBody = $aBuffer; $iFrom = $iStart + 4
        foreach ($oTransform in $oCipher.Transforms) {
            $aOut = New-Object byte[] $iBody
            $null = $oTransform.TransformBlock($aBody, $iFrom, $iBody, $aOut, 0)
            $aBody = $aOut; $iFrom = 0
        }
    }
    $Session.ReceiveStart = $iStart + 4 + $iBody
    $iAt = $iBody - 4
    $iReceived = ([long]$aBody[$iAt] -shl 24) -bor ([long]$aBody[$iAt + 1] -shl 16) -bor ([long]$aBody[$iAt + 2] -shl 8) -bor [long]$aBody[$iAt + 3]
    if ((Get-Ssh1Crc32 $aBody 0 $iAt) -ne $iReceived) { throw "SSH-1 packet CRC check failed: decryption failed or the data was altered." }
    $aPayload = New-Object byte[] ($iLength - 4)
    [System.Buffer]::BlockCopy($aBody, $iPad, $aPayload, 0, $aPayload.Length)
    return ,$aPayload
}

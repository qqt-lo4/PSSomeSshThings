function Send-Ssh1Packet {
    <#
    .SYNOPSIS
        Sends one SSH-1 binary packet (internal).

    .DESCRIPTION
        Packet: length (clear, counts type + data + CRC), 1 to 8 bytes of random padding bringing the
        rest to a multiple of 8, message type, data, CRC-32 of padding + type + data. Everything
        after the length field is encrypted once the session key is in use.

    .PARAMETER Session
        SSH session (protocol 1).

    .PARAMETER Payload
        Message bytes (first byte = message type).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [byte[]]$Payload)
    $iLength = $Payload.Length + 4
    $iPad = 8 - ($iLength % 8)
    $iBody = $iPad + $iLength
    $aWire = New-Object byte[] (4 + $iBody)
    $aWire[0] = [byte](($iLength -shr 24) -band 0xFF); $aWire[1] = [byte](($iLength -shr 16) -band 0xFF)
    $aWire[2] = [byte](($iLength -shr 8) -band 0xFF);  $aWire[3] = [byte]($iLength -band 0xFF)
    $aPadding = New-Object byte[] $iPad
    $script:SshRng.GetBytes($aPadding)
    [System.Buffer]::BlockCopy($aPadding, 0, $aWire, 4, $iPad)
    [System.Buffer]::BlockCopy($Payload, 0, $aWire, 4 + $iPad, $Payload.Length)
    $iCrc = Get-Ssh1Crc32 $aWire 4 ($iPad + $Payload.Length)
    $iAt = 4 + $iPad + $Payload.Length
    $aWire[$iAt] = [byte](($iCrc -shr 24) -band 0xFF); $aWire[$iAt + 1] = [byte](($iCrc -shr 16) -band 0xFF)
    $aWire[$iAt + 2] = [byte](($iCrc -shr 8) -band 0xFF); $aWire[$iAt + 3] = [byte]($iCrc -band 0xFF)
    $oCipher = $Session.SendCipher
    if ($null -ne $oCipher) {
        $aData = $aWire; $iFrom = 4
        foreach ($oTransform in $oCipher.Transforms) {
            $aOut = New-Object byte[] $iBody
            $null = $oTransform.TransformBlock($aData, $iFrom, $iBody, $aOut, 0)
            $aData = $aOut; $iFrom = 0
        }
        [System.Buffer]::BlockCopy($aData, 0, $aWire, 4, $iBody)
    }
    try {
        $Session.Stream.Write($aWire, 0, $aWire.Length)
    } catch {
        $Session.Connected = $false
        throw "SSH connection to $($Session.ComputerName) lost while sending: $($_.Exception.InnerException.Message)"
    }
}

function Send-SshChannelData {
    <#
    .SYNOPSIS
        Sends data on a channel, within the window and packet size granted by the server (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Channel.

    .PARAMETER Data
        Data.

    .PARAMETER TimeoutMs
        Maximum wait for the server to open its window.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [byte[]]$Data, [int]$TimeoutMs = 30000)
    $iOffset = 0
    if ($Session.ProtocolVersion -eq 1) {
        # SSH-1 SSH_CMSG_STDIN_DATA: data length, data (no window)
        while ($iOffset -lt $Data.Length) {
            if ($Channel.Closed) { throw "The session was closed by the server." }
            $iChunk = [int][Math]::Min($Data.Length - $iOffset, $Channel.RemoteMaxPacket)
            $aMessage = New-Object byte[] (5 + $iChunk)
            $aMessage[0] = 16
            $aMessage[1] = [byte](($iChunk -shr 24) -band 0xFF); $aMessage[2] = [byte](($iChunk -shr 16) -band 0xFF)
            $aMessage[3] = [byte](($iChunk -shr 8) -band 0xFF);  $aMessage[4] = [byte]($iChunk -band 0xFF)
            [System.Buffer]::BlockCopy($Data, $iOffset, $aMessage, 5, $iChunk)
            Send-Ssh1Packet $Session $aMessage
            $iOffset += $iChunk
        }
        return
    }
    while ($iOffset -lt $Data.Length) {
        if ($Channel.RemoteWindow -le 0) {
            if (-not (Invoke-SshPump $Session $TimeoutMs { $Channel.RemoteWindow -gt 0 -or $Channel.Closed })) { throw "Timeout: the server does not accept more data on the channel." }
        }
        if ($Channel.Closed) { throw "The channel was closed by the server." }
        $iChunk = [int][Math]::Min([Math]::Min($Data.Length - $iOffset, $Channel.RemoteMaxPacket), $Channel.RemoteWindow)
        # SSH_MSG_CHANNEL_DATA: recipient channel, data length, data
        $iRemote = [long]$Channel.RemoteId
        $aMessage = New-Object byte[] (9 + $iChunk)
        $aMessage[0] = 94
        $aMessage[1] = [byte](($iRemote -shr 24) -band 0xFF); $aMessage[2] = [byte](($iRemote -shr 16) -band 0xFF)
        $aMessage[3] = [byte](($iRemote -shr 8) -band 0xFF);  $aMessage[4] = [byte]($iRemote -band 0xFF)
        $aMessage[5] = [byte](($iChunk -shr 24) -band 0xFF);  $aMessage[6] = [byte](($iChunk -shr 16) -band 0xFF)
        $aMessage[7] = [byte](($iChunk -shr 8) -band 0xFF);   $aMessage[8] = [byte]($iChunk -band 0xFF)
        [System.Buffer]::BlockCopy($Data, $iOffset, $aMessage, 9, $iChunk)
        Send-SshPacket $Session $aMessage
        $Channel.RemoteWindow -= $iChunk
        $iOffset += $iChunk
    }
}

function Invoke-SshDispatch {
    <#
    .SYNOPSIS
        Handles a message of the connection layer (RFC 4254) (internal).

    .DESCRIPTION
        Channel data and extended data (stderr) go to the channel buffers, window adjustments and
        replies are recorded, exit-status / exit-signal are kept, and requests the client does not
        serve (port forwarding, keepalive...) are declined politely.

    .PARAMETER Session
        SSH session.

    .PARAMETER Payload
        The message.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [byte[]]$Payload)
    # Fast path for SSH_MSG_CHANNEL_DATA, read in place: channel (4 bytes), length (4 bytes), data
    if ($Payload[0] -eq 94 -and $Payload.Length -ge 9) {
        $iLocal = ([int]$Payload[1] -shl 24) -bor ([int]$Payload[2] -shl 16) -bor ([int]$Payload[3] -shl 8) -bor [int]$Payload[4]
        $iCount = ([int]$Payload[5] -shl 24) -bor ([int]$Payload[6] -shl 16) -bor ([int]$Payload[7] -shl 8) -bor [int]$Payload[8]
        $oChannel = $Session.Channels[$iLocal]
        if ($null -ne $oChannel -and $iCount -ge 0 -and 9 + $iCount -le $Payload.Length) {
            $oChannel.Output.Write($Payload, 9, $iCount)
            $oChannel.LocalWindow -= $iCount
            if ($oChannel.LocalWindow -lt ($script:SshWindowSize / 2)) { Update-SshChannelWindow $Session $oChannel 0 }
            return
        }
    }
    $oReader = New-SshReader $Payload 1
    switch ([int]$Payload[0]) {
        80 {
            $null = Read-SshText $oReader
            if (Read-SshBoolean $oReader) { Send-SshPacket $Session ([byte[]]@(82)) }
        }
        81 { $Session.GlobalReplies.Enqueue($true) }
        82 { $Session.GlobalReplies.Enqueue($false) }
        90 {
            $sType = Read-SshText $oReader
            $iSender = Read-SshUInt32 $oReader
            $oWriter = New-SshWriter 92
            Write-SshUInt32 $oWriter $iSender
            Write-SshUInt32 $oWriter 1
            Write-SshString $oWriter "Channel type '$sType' is not accepted by this client"
            Write-SshString $oWriter ""
            Send-SshPacket $Session $oWriter.ToArray()
        }
        default {
            $iLocal = [int](Read-SshUInt32 $oReader)
            $oChannel = $Session.Channels[$iLocal]
            if ($null -eq $oChannel) { Write-Verbose "Message $($Payload[0]) for unknown channel $iLocal ignored."; return }
            switch ([int]$Payload[0]) {
                91 {
                    $oChannel.RemoteId = Read-SshUInt32 $oReader
                    $oChannel.RemoteWindow = Read-SshUInt32 $oReader
                    $oChannel.RemoteMaxPacket = [int][Math]::Min((Read-SshUInt32 $oReader), $script:SshMaxDataPacket)
                    $oChannel.Opened = $true
                }
                92 {
                    $iReason = Read-SshUInt32 $oReader
                    $oChannel.OpenFailure = "$(Read-SshText $oReader) (reason $iReason)"
                    $oChannel.Closed = $true
                }
                93 { $oChannel.RemoteWindow += Read-SshUInt32 $oReader }
                94 {
                    $aData = Read-SshBytes $oReader
                    $oChannel.Output.Write($aData, 0, $aData.Length)
                    Update-SshChannelWindow $Session $oChannel $aData.Length
                }
                95 {
                    $null = Read-SshUInt32 $oReader
                    $aData = Read-SshBytes $oReader
                    $oChannel.ErrorOutput.Write($aData, 0, $aData.Length)
                    Update-SshChannelWindow $Session $oChannel $aData.Length
                }
                96 { $oChannel.Eof = $true }
                97 {
                    $oChannel.Closed = $true
                    if (-not $oChannel.CloseSent -and $Session.Connected) {
                        $oWriter = New-SshWriter 97
                        Write-SshUInt32 $oWriter $oChannel.RemoteId
                        Send-SshPacket $Session $oWriter.ToArray()
                        $oChannel.CloseSent = $true
                    }
                    $Session.Channels.Remove($oChannel.LocalId)
                }
                98 {
                    $sRequest = Read-SshText $oReader
                    $bWantReply = Read-SshBoolean $oReader
                    switch ($sRequest) {
                        "exit-status" { $oChannel.ExitStatus = [int](Read-SshUInt32 $oReader) }
                        "exit-signal" {
                            $sSignal = Read-SshText $oReader
                            $null = Read-SshBoolean $oReader
                            $sMessage = Read-SshText $oReader
                            $oChannel.ExitSignal = if ($sMessage) { "$sSignal ($sMessage)" } else { $sSignal }
                        }
                    }
                    if ($bWantReply) {
                        $oWriter = New-SshWriter 100
                        Write-SshUInt32 $oWriter $oChannel.RemoteId
                        Send-SshPacket $Session $oWriter.ToArray()
                    }
                }
                99 { $oChannel.RequestReplies.Enqueue($true) }
                100 { $oChannel.RequestReplies.Enqueue($false) }
                default { Write-Verbose "Message $($Payload[0]) ignored." }
            }
        }
    }
}

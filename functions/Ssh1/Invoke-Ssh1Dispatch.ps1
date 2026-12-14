function Invoke-Ssh1Dispatch {
    <#
    .SYNOPSIS
        Handles an SSH-1 message of the session phase (internal).

    .DESCRIPTION
        SSH-1 has a single session per connection, represented by channel 0 so that the exec and
        shell functions work as with SSH-2: STDOUT / STDERR data go to the channel buffers, SUCCESS
        and FAILURE answer the preparatory requests (pseudo-terminal), EXITSTATUS gives the exit
        status, is confirmed and ends the connection. Channels opened by the server (forwarding,
        never requested) are refused.

    .PARAMETER Session
        SSH session (protocol 1).

    .PARAMETER Payload
        The message.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [byte[]]$Payload)
    $oSessionChannel = $Session.Channels[0]
    switch ([int]$Payload[0]) {
        17 {
            # SSH_SMSG_STDOUT_DATA, read in place: length (4 bytes), data
            $iCount = ([int]$Payload[1] -shl 24) -bor ([int]$Payload[2] -shl 16) -bor ([int]$Payload[3] -shl 8) -bor [int]$Payload[4]
            if ($null -ne $oSessionChannel -and $iCount -ge 0 -and 5 + $iCount -le $Payload.Length) { $oSessionChannel.Output.Write($Payload, 5, $iCount) }
        }
        18 {
            $aData = Read-SshBytes (New-SshReader $Payload 1)
            if ($null -ne $oSessionChannel) { $oSessionChannel.ErrorOutput.Write($aData, 0, $aData.Length) }
        }
        14 { if ($null -ne $oSessionChannel) { $oSessionChannel.RequestReplies.Enqueue($true) } }
        15 { if ($null -ne $oSessionChannel) { $oSessionChannel.RequestReplies.Enqueue($false) } }
        20 {
            $iStatus = [int](Read-SshUInt32 (New-SshReader $Payload 1))
            if ($null -ne $oSessionChannel) { $oSessionChannel.ExitStatus = $iStatus; $oSessionChannel.Eof = $true }
            # SSH_CMSG_EXIT_CONFIRMATION, after which the server closes the connection
            try { Send-Ssh1Packet $Session ([byte[]]@(33)) } catch { Write-Verbose "Exit confirmation not sent: $_" }
            Close-SshTransport $Session
        }
        1 { Write-Verbose (Get-Ssh1DisconnectMessage $Session $Payload) }
        { $_ -in 27, 29, 31 } {
            # X11, port or agent channel opened by the server: SSH_MSG_CHANNEL_OPEN_FAILURE
            $oWriter = New-SshWriter 22
            Write-SshUInt32 $oWriter (Read-SshUInt32 (New-SshReader $Payload 1))
            Send-Ssh1Packet $Session $oWriter.ToArray()
        }
        default { Write-Verbose "SSH-1 message $($Payload[0]) ignored." }
    }
}

function Close-SshChannel {
    <#
    .SYNOPSIS
        Closes a channel and waits briefly for the server to confirm (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Channel.

    .PARAMETER TimeoutMs
        Maximum wait for the confirmation.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [int]$TimeoutMs = 5000)
    if (-not $Session.Connected) { return }
    # SSH-1 has no channel close: the session ends with the exit status of the command or shell
    if (-not $Channel.CloseSent -and $Channel.RemoteId -ge 0 -and $Session.ProtocolVersion -ne 1) {
        $oWriter = New-SshWriter 97
        Write-SshUInt32 $oWriter $Channel.RemoteId
        Send-SshPacket $Session $oWriter.ToArray()
        $Channel.CloseSent = $true
    }
    $null = Invoke-SshPump $Session $TimeoutMs { $Channel.Closed }
    $Session.Channels.Remove($Channel.LocalId)
}

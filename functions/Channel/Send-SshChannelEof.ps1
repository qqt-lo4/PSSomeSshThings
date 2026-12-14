function Send-SshChannelEof {
    <#
    .SYNOPSIS
        Tells the server that the client will send no more data on a channel (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Channel.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel)
    if ($Channel.EofSent -or $Channel.Closed) { return }
    if ($Session.ProtocolVersion -eq 1) {
        # SSH_CMSG_EOF
        Send-Ssh1Packet $Session ([byte[]]@(19))
        $Channel.EofSent = $true
        return
    }
    $oWriter = New-SshWriter 96
    Write-SshUInt32 $oWriter $Channel.RemoteId
    Send-SshPacket $Session $oWriter.ToArray()
    $Channel.EofSent = $true
}

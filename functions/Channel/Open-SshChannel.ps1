function Open-SshChannel {
    <#
    .SYNOPSIS
        Opens a "session" channel (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER TimeoutMs
        Timeout.

    .OUTPUTS
        PSCustomObject (channel state).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [int]$TimeoutMs)
    if ($Session.ProtocolVersion -eq 1) {
        # SSH-1: the single session of the connection stands for channel 0, open from the start
        if ($Session.Ssh1.SessionUsed) { throw "SSH-1 runs a single command or shell per connection, and the session to $($Session.ComputerName) is already used. Open a new session with New-SshSession." }
        Assert-SshSession $Session
        $Session.Ssh1.SessionUsed = $true
        $oChannel = New-SshChannelState -LocalId 0
        $oChannel.RemoteId = 0; $oChannel.Opened = $true
        $oChannel.RemoteWindow = [long]::MaxValue; $oChannel.RemoteMaxPacket = 16384
        $Session.Channels[0] = $oChannel
        return $oChannel
    }
    $oChannel = New-SshChannelState -LocalId $Session.NextChannelId
    $Session.NextChannelId++
    $Session.Channels[$oChannel.LocalId] = $oChannel
    $oWriter = New-SshWriter 90
    Write-SshString $oWriter "session"
    Write-SshUInt32 $oWriter $oChannel.LocalId
    Write-SshUInt32 $oWriter $script:SshWindowSize
    Write-SshUInt32 $oWriter $script:SshMaxDataPacket
    Send-SshPacket $Session $oWriter.ToArray()
    $bDone = Invoke-SshPump $Session $TimeoutMs { $oChannel.Opened -or $null -ne $oChannel.OpenFailure }
    if ($null -ne $oChannel.OpenFailure) { throw "The server refused to open a channel: $($oChannel.OpenFailure)." }
    if (-not $bDone) { throw "Timeout while opening a channel on $($Session.ComputerName)." }
    return $oChannel
}

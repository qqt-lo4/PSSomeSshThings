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

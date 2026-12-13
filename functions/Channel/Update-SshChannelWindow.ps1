function Update-SshChannelWindow {
    <#
    .SYNOPSIS
        Accounts for received channel data and opens the window again when half used (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Channel.

    .PARAMETER Count
        Bytes received.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [int]$Count)
    $Channel.LocalWindow -= $Count
    if ($Channel.LocalWindow -lt ($script:SshWindowSize / 2) -and -not $Channel.Closed) {
        $iAdd = $script:SshWindowSize - $Channel.LocalWindow
        $oWriter = New-SshWriter 93
        Write-SshUInt32 $oWriter $Channel.RemoteId
        Write-SshUInt32 $oWriter $iAdd
        Send-SshPacket $Session $oWriter.ToArray()
        $Channel.LocalWindow += $iAdd
    }
}

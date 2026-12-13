function New-SshChannelState {
    <#
    .SYNOPSIS
        Creates the state of a channel (internal).

    .PARAMETER LocalId
        Channel number on the client side.

    .OUTPUTS
        PSCustomObject

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([int]$LocalId)
    return [pscustomobject]@{
        PSTypeName = "PSSomeSshThings.Channel"
        LocalId = $LocalId; RemoteId = -1
        LocalWindow = [long]$script:SshWindowSize; RemoteWindow = [long]0; RemoteMaxPacket = 32768
        Output = New-Object System.IO.MemoryStream
        ErrorOutput = New-Object System.IO.MemoryStream
        ExitStatus = $null; ExitSignal = $null
        Opened = $false; OpenFailure = $null
        Eof = $false; Closed = $false; CloseSent = $false; EofSent = $false
        RequestReplies = New-Object System.Collections.Queue
    }
}

function Send-SshChannelRequest {
    <#
    .SYNOPSIS
        Sends a channel request (pty-req, shell, exec, subsystem, env, window-change, signal) (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Channel.

    .PARAMETER Type
        Request type.

    .PARAMETER Data
        Request specific fields (already encoded).

    .PARAMETER WantReply
        Wait for the answer of the server.

    .PARAMETER TimeoutMs
        Timeout when waiting for the answer.

    .OUTPUTS
        System.Boolean (accepted) when WantReply; nothing otherwise.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [string]$Type, [byte[]]$Data, [bool]$WantReply, [int]$TimeoutMs = 30000)
    if ($Session.ProtocolVersion -eq 1) { return (Send-Ssh1SessionRequest $Session $Channel $Type $Data $WantReply $TimeoutMs) }
    $oWriter = New-SshWriter 98
    Write-SshUInt32 $oWriter $Channel.RemoteId
    Write-SshString $oWriter $Type
    Write-SshBoolean $oWriter $WantReply
    Write-SshRaw $oWriter $Data
    Send-SshPacket $Session $oWriter.ToArray()
    if (-not $WantReply) { return }
    $bDone = Invoke-SshPump $Session $TimeoutMs { $Channel.RequestReplies.Count -gt 0 -or $Channel.Closed }
    if ($Channel.RequestReplies.Count -gt 0) { return [bool]$Channel.RequestReplies.Dequeue() }
    if (-not $bDone) { throw "Timeout waiting for the answer to the '$Type' request." }
    return $false
}

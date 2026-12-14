function Invoke-SshPump {
    <#
    .SYNOPSIS
        Processes incoming messages until a condition is met or a timeout expires (internal).

    .DESCRIPTION
        The condition is evaluated before each wait. Re-keying is started by the client after 1 GiB
        of traffic (SSH-2 only: SSH-1 has no re-keying).

    .PARAMETER Session
        SSH session.

    .PARAMETER TimeoutMs
        Maximum time.

    .PARAMETER Until
        Condition (scriptblock); without it, processes what is already available and returns.

    .OUTPUTS
        System.Boolean ($true when the condition is met).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [int]$TimeoutMs, [scriptblock]$Until)
    $oWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $bSsh1 = $Session.ProtocolVersion -eq 1
    while ($true) {
        if ($null -ne $Until -and (& $Until)) { return $true }
        if (-not $Session.Connected) { if ($null -ne $Until) { return [bool](& $Until) } else { return $false } }
        if ($Session.BytesSinceKex -gt 1073741824 -and -not $Session.InKex -and -not $bSsh1) { Invoke-SshKeyExchange -Session $Session }
        if ($Session.PendingMessages.Count -gt 0) {
            Invoke-SshDispatch $Session (Receive-SshMessage $Session)
            continue
        }
        $iLeft = $TimeoutMs - [int]$oWatch.ElapsedMilliseconds
        if ($null -eq $Until) { $iLeft = 0 }
        if ($iLeft -lt 0) { return $false }
        if (Wait-SshData $Session ([Math]::Min($iLeft, 200))) {
            if ($Session.ReceiveEnd -eq $Session.ReceiveStart -and -not $Session.Stream.DataAvailable -and $Session.Socket.Available -eq 0) {
                # Readable without data: the server closed the connection
                $Session.Connected = $false
                Close-SshTransport $Session
                continue
            }
            if ($bSsh1) { Invoke-Ssh1Dispatch $Session (Receive-Ssh1Message $Session) }
            else { Invoke-SshDispatch $Session (Receive-SshMessage $Session) }
        } elseif ($null -eq $Until) {
            return $false
        }
    }
}

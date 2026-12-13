function Request-SshStreamData {
    <#
    .SYNOPSIS
        Makes sure at least Count bytes wait in the receive buffer of a session (internal).

    .DESCRIPTION
        The session keeps its own receive buffer (ReceiveBuffer, between ReceiveStart and ReceiveEnd):
        one network read brings as many bytes as available, often several packets, so most packets
        are taken from memory without a call to the network. The bytes still waiting are moved to
        the start of the buffer when space is needed, and the buffer grows for a larger packet.
        Blocks until the bytes arrive; the stream read timeout of the session bounds the wait.

    .PARAMETER Session
        SSH session.

    .PARAMETER Count
        Number of bytes needed from ReceiveStart.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [int]$Count)
    $aBuffer = $Session.ReceiveBuffer
    $iStart = $Session.ReceiveStart
    $iEnd = $Session.ReceiveEnd
    if ($iStart + $Count -gt $aBuffer.Length) {
        $iWaiting = $iEnd - $iStart
        if ($Count -gt $aBuffer.Length) {
            $aLarger = New-Object byte[] ([Math]::Max($Count, $aBuffer.Length * 2))
            [System.Buffer]::BlockCopy($aBuffer, $iStart, $aLarger, 0, $iWaiting)
            $aBuffer = $aLarger
            $Session.ReceiveBuffer = $aBuffer
        } elseif ($iWaiting -gt 0) {
            [System.Buffer]::BlockCopy($aBuffer, $iStart, $aBuffer, 0, $iWaiting)
        }
        $iStart = 0
        $iEnd = $iWaiting
        $Session.ReceiveStart = 0
        $Session.ReceiveEnd = $iEnd
    }
    while ($iEnd - $iStart -lt $Count) {
        try {
            $iRead = $Session.Stream.Read($aBuffer, $iEnd, $aBuffer.Length - $iEnd)
        } catch {
            $Session.Connected = $false
            throw "SSH connection to $($Session.ComputerName) lost: $($_.Exception.InnerException.Message)"
        }
        if ($iRead -le 0) {
            $Session.Connected = $false
            throw "SSH connection closed by $($Session.ComputerName)."
        }
        $iEnd += $iRead
        $Session.ReceiveEnd = $iEnd
    }
}

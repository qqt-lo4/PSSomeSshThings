function Wait-SshData {
    <#
    .SYNOPSIS
        Waits until data can be read from the connection of a session (internal).

    .DESCRIPTION
        Data already in the receive buffer of the session counts. Otherwise polls the socket, so a packet is only read once it has started to arrive and a timeout never
        interrupts a packet half-way.

    .PARAMETER Session
        SSH session.

    .PARAMETER TimeoutMs
        Maximum wait in milliseconds (0: just check).

    .OUTPUTS
        System.Boolean ($true when data, or a closed connection, can be read).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [int]$TimeoutMs)
    if ($Session.ReceiveEnd -gt $Session.ReceiveStart) { return $true }
    if ($Session.Stream.DataAvailable) { return $true }
    $iMicroseconds = [int][Math]::Min([long]$TimeoutMs * 1000, [int]::MaxValue)
    return $Session.Socket.Poll($iMicroseconds, [System.Net.Sockets.SelectMode]::SelectRead)
}

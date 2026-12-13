function Read-SshStreamBytes {
    <#
    .SYNOPSIS
        Reads exactly Count bytes from the network stream of a session (internal).

    .DESCRIPTION
        Takes the bytes from the receive buffer of the session (see Request-SshStreamData), which
        reads the network when needed. Blocks until the bytes arrive; the stream read timeout of the
        session bounds the wait. A connection closed by the server is reported as such.

    .PARAMETER Session
        SSH session.

    .PARAMETER Count
        Number of bytes.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [int]$Count)
    if ($Session.ReceiveEnd - $Session.ReceiveStart -lt $Count) { Request-SshStreamData $Session $Count }
    $aResult = New-Object byte[] $Count
    [System.Buffer]::BlockCopy($Session.ReceiveBuffer, $Session.ReceiveStart, $aResult, 0, $Count)
    $Session.ReceiveStart += $Count
    return ,$aResult
}

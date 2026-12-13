function Close-SshTransport {
    <#
    .SYNOPSIS
        Closes the TCP connection and disposes the keys of a session (internal).

    .PARAMETER Session
        SSH session.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    $Session.Connected = $false
    Close-SshCryptoState $Session "Send"
    Close-SshCryptoState $Session "Receive"
    $Session.SendCipher = $null; $Session.ReceiveCipher = $null; $Session.SendMac = $null; $Session.ReceiveMac = $null
    if ($Session.Stream) { try { $Session.Stream.Dispose() } catch {} }
    if ($Session.Tcp) { try { $Session.Tcp.Close() } catch {} }
    foreach ($oChannel in @($Session.Channels.Values)) { $oChannel.Closed = $true }
}

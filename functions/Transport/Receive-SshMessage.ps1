function Receive-SshMessage {
    <#
    .SYNOPSIS
        Returns the next message for the authentication or connection layer (internal).

    .DESCRIPTION
        Handles the transport messages on the way: IGNORE, DEBUG and UNIMPLEMENTED are skipped,
        EXT_INFO is recorded (server-sig-algs), KEXINIT starts a re-keying, DISCONNECT ends the
        session with an error. Messages put aside during a re-keying come first.

    .PARAMETER Session
        SSH session.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    if ($Session.PendingMessages.Count -gt 0) { return ,[byte[]]$Session.PendingMessages.Dequeue() }
    while ($true) {
        $aPayload = Receive-SshPacket $Session
        switch ([int]$aPayload[0]) {
            1 { throw (Get-SshDisconnectMessage $Session $aPayload) }
            2 { continue }
            3 { continue }
            4 {
                $oReader = New-SshReader $aPayload 2
                Write-Verbose "Server debug message: $(Read-SshText $oReader)"
                continue
            }
            7 { Read-SshExtInfo $Session $aPayload; continue }
            20 { Invoke-SshKeyExchange -Session $Session -ServerKexInit $aPayload; continue }
            default { return ,$aPayload }
        }
    }
}

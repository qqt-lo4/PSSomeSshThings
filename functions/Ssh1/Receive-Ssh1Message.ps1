function Receive-Ssh1Message {
    <#
    .SYNOPSIS
        Returns the next SSH-1 message, skipping IGNORE and DEBUG (internal).

    .DESCRIPTION
        DISCONNECT is returned like the other messages: the caller decides whether it is an error
        (key exchange, authentication) or the normal end of the session.

    .PARAMETER Session
        SSH session (protocol 1).

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    while ($true) {
        $aPayload = Receive-Ssh1Packet $Session
        switch ([int]$aPayload[0]) {
            32 { continue }
            36 {
                $oReader = New-SshReader $aPayload 1
                Write-Verbose "Server debug message: $(Read-SshText $oReader)"
                continue
            }
            default { return ,$aPayload }
        }
    }
}

function Remove-SshSession {
    <#
    .SYNOPSIS
        Closes an SSH session.

    .PARAMETER Session
        SSH session (New-SshSession).

    .EXAMPLE
        Remove-SshSession $s

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline)]
        [object]$Session
    )
    process {
        if ($Session.Connected) {
            try {
                $oWriter = New-SshWriter 1
                if ($Session.ProtocolVersion -eq 1) {
                    Write-SshString $oWriter "Closed by the client"
                    Send-Ssh1Packet $Session $oWriter.ToArray()
                } else {
                    Write-SshUInt32 $oWriter 11
                    Write-SshString $oWriter "Closed by the client"
                    Write-SshString $oWriter ""
                    Send-SshPacket $Session $oWriter.ToArray()
                }
            } catch { Write-Verbose "Disconnect message not sent: $_" }
        }
        Close-SshTransport $Session
    }
}

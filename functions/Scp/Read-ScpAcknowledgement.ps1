function Read-ScpAcknowledgement {
    <#
    .SYNOPSIS
        Reads the one-byte answer of the remote scp (0 = ok, 1 = error, 2 = fatal error) (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        scp channel.

    .PARAMETER TimeoutMs
        Maximum wait.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [int]$TimeoutMs)
    $iCode = (Read-SshChannelBytes $Session $Channel 1 $TimeoutMs)[0]
    if ($iCode -eq 0) { return }
    $sMessage = Read-SshChannelLine $Session $Channel $TimeoutMs
    throw "scp on $($Session.ComputerName): $sMessage"
}

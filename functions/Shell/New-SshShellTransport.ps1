function New-SshShellTransport {
    <#
    .SYNOPSIS
        Wraps an SSH session channel as a transport for the shells of PSSomeShellThings (internal).

    .DESCRIPTION
        Receive pumps the SSH messages until channel data arrives (or WaitMs expires) and returns the
        data and extended data (stderr) together, as a terminal shows them. Send writes channel data,
        Close sends EOF and closes the channel; the SSH session stays open.

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Session channel with a shell running.

    .OUTPUTS
        PSCustomObject (transport for New-ShellState).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel)
    return [pscustomobject]@{
        Name         = "SSH"
        ComputerName = $Session.ComputerName
        Session      = $Session
        Channel      = $Channel
        Receive      = {
            Param($Transport, [int]$WaitMs)
            $oShellChannel = $Transport.Channel
            if ($oShellChannel.Output.Length -eq 0 -and $oShellChannel.ErrorOutput.Length -eq 0 -and -not $oShellChannel.Closed) {
                $null = Invoke-SshPump $Transport.Session $WaitMs { $oShellChannel.Output.Length -gt 0 -or $oShellChannel.ErrorOutput.Length -gt 0 -or $oShellChannel.Closed }
            } else {
                $null = Invoke-SshPump $Transport.Session 0 $null
            }
            return ,(Join-CryptoBytes (Read-SshChannelBuffer $oShellChannel) (Read-SshChannelBuffer $oShellChannel -ErrorStream))
        }
        Send         = {
            Param($Transport, [byte[]]$Data)
            Assert-SshSession $Transport.Session
            Send-SshChannelData $Transport.Session $Transport.Channel $Data
        }
        IsOpen       = {
            Param($Transport)
            $Transport.Session.Connected -and -not $Transport.Channel.Closed
        }
        Close        = {
            Param($Transport)
            if ($Transport.Session.Connected) {
                Send-SshChannelEof $Transport.Session $Transport.Channel
                Close-SshChannel $Transport.Session $Transport.Channel 2000
            }
        }
    }
}

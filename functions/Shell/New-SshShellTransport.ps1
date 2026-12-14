function New-SshShellTransport {
    <#
    .SYNOPSIS
        Wraps an SSH session channel as a transport for the shells of PSSomeShellThings (internal).

    .DESCRIPTION
        Receive pumps the SSH messages until channel data arrives (or WaitMs expires) and returns the
        data and extended data (stderr) together, as a terminal shows them. Send writes channel data,
        Resize sends a window-change request, Close sends EOF and closes the channel; the SSH session
        stays open.

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Session channel with a shell running.

    .PARAMETER Columns
        Terminal width given in the pseudo-terminal request.

    .PARAMETER Rows
        Terminal height given in the pseudo-terminal request.

    .OUTPUTS
        PSCustomObject (transport for New-ShellState).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [int]$Columns, [int]$Rows)
    return [pscustomobject]@{
        Name         = "SSH"
        ComputerName = $Session.ComputerName
        Session      = $Session
        Channel      = $Channel
        Columns      = $Columns
        Rows         = $Rows
        Resize       = {
            Param($Transport, [int]$Columns, [int]$Rows)
            $oSize = New-SshWriter
            Write-SshUInt32 $oSize $Columns; Write-SshUInt32 $oSize $Rows; Write-SshUInt32 $oSize 0; Write-SshUInt32 $oSize 0
            Send-SshChannelRequest $Transport.Session $Transport.Channel "window-change" $oSize.ToArray() $false
            $Transport.Columns = $Columns; $Transport.Rows = $Rows
        }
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

function Invoke-SshCommand {
    <#
    .SYNOPSIS
        Runs commands on the server ("exec" channel) and returns their output and exit status.

    .DESCRIPTION
        Each command runs in its own channel, like "ssh host command". Standard input can be given;
        it is sent then closed. The exit status is returned as is (a non-zero status is not an error).

        Many network devices accept only one exec channel per session, or none: use New-SshShell
        and Invoke-SshShellCommand with them.

    .PARAMETER Session
        SSH session (New-SshSession).

    .PARAMETER Command
        Command(s), also from the pipeline.

    .PARAMETER StandardInput
        Data sent to the standard input: text, lines (joined with LF), or bytes.

    .PARAMETER TimeoutSec
        Maximum duration of each command.

    .PARAMETER Pty
        Allocate a pseudo-terminal (some commands need one, e.g. sudo with a password prompt).

    .PARAMETER OutputOnly
        Return only the output lines instead of the result objects.

    .OUTPUTS
        PSCustomObject: ComputerName, Command, Output, Error, ExitStatus, ExitSignal, Duration;
        or System.String[] with -OutputOnly.

    .EXAMPLE
        Invoke-SshCommand $s "uname -a; id"

    .EXAMPLE
        "df -h", "uptime" | Invoke-SshCommand $s | Format-Table Command, ExitStatus, Output

    .EXAMPLE
        Invoke-SshCommand $s "sort | uniq -c" -StandardInput "b", "a", "b" -OutputOnly

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Session,
        [Parameter(Mandatory, Position = 1, ValueFromPipeline)]
        [string[]]$Command,
        [Alias("Stdin")]
        [object]$StandardInput,
        [ValidateRange(1, 864000)]
        [int]$TimeoutSec = 60,
        [switch]$Pty,
        [switch]$OutputOnly
    )
    begin {
        Assert-SshSession $Session
        $oEncoding = $Session.Encoding
        $aInput = $null
        if ($null -ne $StandardInput) {
            if ($StandardInput -is [byte[]]) { $aInput = $StandardInput } else { $aInput = $oEncoding.GetBytes((@($StandardInput) -join "`n") + "`n") }
        }
    }
    process {
        foreach ($sCommand in $Command) {
            $oWatch = [System.Diagnostics.Stopwatch]::StartNew()
            $oChannel = Open-SshChannel $Session $Session.Options.TimeoutMs
            try {
                if ($Pty) {
                    $bPty = Send-SshChannelRequest $Session $oChannel "pty-req" (New-SshPtyRequestData "xterm" 200 50) $true $Session.Options.TimeoutMs
                    if (-not $bPty) { Write-Warning "The server refused the pseudo-terminal." }
                }
                $oData = New-SshWriter
                Write-SshString $oData $sCommand $oEncoding
                if (-not (Send-SshChannelRequest $Session $oChannel "exec" $oData.ToArray() $true $Session.Options.TimeoutMs)) {
                    throw "The server refused to run '$sCommand' (exec channel not allowed: use New-SshShell)."
                }
                if ($null -ne $aInput) { Send-SshChannelData $Session $oChannel $aInput }
                Send-SshChannelEof $Session $oChannel
                $bDone = Invoke-SshPump $Session ($TimeoutSec * 1000) { $oChannel.Closed -or ($oChannel.Eof -and $null -ne $oChannel.ExitStatus) }
                if (-not $bDone) { Write-Warning "Timeout ($TimeoutSec s) for '$sCommand': partial output returned." }
                $sOutput = $oEncoding.GetString((Read-SshChannelBuffer $oChannel))
                $sError = $oEncoding.GetString((Read-SshChannelBuffer $oChannel -ErrorStream))
            } finally {
                Close-SshChannel $Session $oChannel 2000
            }
            if ($OutputOnly) {
                $aLines = @($sOutput -split "\r?\n")
                if ($aLines.Count -gt 0 -and $aLines[-1] -eq "") { $aLines = @($aLines | Select-Object -First ($aLines.Count - 1)) }
                $aLines
            } else {
                [pscustomobject]@{
                    PSTypeName   = "PSSomeSshThings.CommandResult"
                    ComputerName = $Session.ComputerName
                    Command      = $sCommand
                    Output       = $sOutput
                    Error        = $sError
                    ExitStatus   = $oChannel.ExitStatus
                    ExitSignal   = $oChannel.ExitSignal
                    Duration     = $oWatch.Elapsed
                }
            }
        }
    }
}

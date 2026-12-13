function New-SshShell {
    <#
    .SYNOPSIS
        Opens an interactive shell with a pseudo-terminal, the way network equipment expects it.

    .DESCRIPTION
        The output is cleaned as it arrives (ANSI sequences, carriage returns, backspaces) and the
        pager prompts ("--More--"...) are answered automatically, so long command outputs come in
        one piece. With -Prompt, waits for the first prompt before returning.

    .PARAMETER Session
        SSH session (New-SshSession).

    .PARAMETER Prompt
        Regular expression of the prompt, anchored at the end (e.g. '[\w\-\.\(\)]+[>#]\s*$'). Used by
        Invoke-SshShellCommand.

    .PARAMETER TerminalType
        Terminal type (vt100).

    .PARAMETER Columns
        Terminal width (250: long lines are not wrapped by the equipment).

    .PARAMETER Rows
        Terminal height.

    .PARAMETER TimeoutSec
        Maximum wait for the first prompt.

    .PARAMETER NewLine
        Line ending sent after each command ("`r", as a keyboard does).

    .PARAMETER PagerPattern
        Regular expression of the pager prompts; empty to disable the automatic answer.

    .PARAMETER PagerResponse
        Text sent to a pager prompt (a space).

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.Shell); InitialOutput holds what was shown before the prompt.

    .EXAMPLE
        $sh = New-SshShell $s -Prompt '[\w\-\.\(\)]+[>#]\s*$'

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Session,
        [string]$Prompt,
        [string]$TerminalType = "vt100",
        [ValidateRange(20, 10000)]
        [int]$Columns = 250,
        [ValidateRange(5, 10000)]
        [int]$Rows = 50,
        [ValidateRange(1, 3600)]
        [int]$TimeoutSec = 30,
        [string]$NewLine = "`r",
        [AllowEmptyString()]
        [string]$PagerPattern = '--\s?[Mm]ore\s?--|<--- More --->|Press any key to continue|-- More --',
        [string]$PagerResponse = " "
    )
    Assert-SshSession $Session
    $oChannel = Open-SshChannel $Session $Session.Options.TimeoutMs
    try {
        if (-not (Send-SshChannelRequest $Session $oChannel "pty-req" (New-SshPtyRequestData $TerminalType $Columns $Rows) $true $Session.Options.TimeoutMs)) {
            Write-Warning "The server refused the pseudo-terminal; the shell is opened without it."
        }
        if (-not (Send-SshChannelRequest $Session $oChannel "shell" $null $true $Session.Options.TimeoutMs)) {
            throw "The server refused to open a shell."
        }
    } catch {
        Close-SshChannel $Session $oChannel 2000
        throw
    }
    $oShell = [pscustomobject]@{
        PSTypeName    = "PSSomeSshThings.Shell"
        Session       = $Session
        Channel       = $oChannel
        Prompt        = $Prompt
        NewLine       = $NewLine
        PagerPattern  = $PagerPattern
        PagerResponse = $PagerResponse
        Encoding      = $Session.Encoding
        Decoder       = $Session.Encoding.GetDecoder()
        Buffer        = New-Object System.Text.StringBuilder
        EscapeCarry   = ""
        PendingReturn = $false
        InitialOutput = ""
    }
    if ($Prompt) {
        $oResult = Wait-SshShell -Shell $oShell -Pattern @($Prompt) -TimeoutSec $TimeoutSec -NoThrow
        if ($oResult.TimedOut) { Write-Warning "No prompt matching '$Prompt' within $TimeoutSec s; received: $($oResult.Output | Select-Object -Last 1)" }
        $oShell.InitialOutput = $oResult.Output
    } else {
        $oShell.InitialOutput = Read-SshShell -Shell $oShell -TimeoutSec ([Math]::Min($TimeoutSec, 5)) -IdleMs 800
    }
    return $oShell
}

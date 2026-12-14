function New-SshShell {
    <#
    .SYNOPSIS
        Opens an interactive shell with a pseudo-terminal, the way network equipment expects it.

    .DESCRIPTION
        The output is cleaned as it arrives (ANSI sequences, carriage returns, backspaces) and the
        pager prompts ("--More--"...) are answered automatically, so long command outputs come in
        one piece. With -Prompt, waits for the first prompt before returning.

        The shell is used with the cmdlets of PSSomeShellThings: Invoke-ShellCommand, Send-ShellText,
        Read-ShellText, Wait-ShellPattern, Close-Shell (also available under their former names
        Invoke-SshShellCommand, Send-SshShell, Read-SshShell, Wait-SshShell, Close-SshShell).

    .PARAMETER Session
        SSH session (New-SshSession).

    .PARAMETER Prompt
        Regular expression of the prompt, anchored at the end (e.g. '[\w\-\.\(\)]+[>#]\s*$'). Used by
        Invoke-ShellCommand.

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
        PSCustomObject (PSSomeSshThings.Shell, PSSomeShellThings.Shell); InitialOutput holds what was
        shown before the prompt.

    .EXAMPLE
        $sh = New-SshShell $s -Prompt '[\w\-\.\(\)]+[>#]\s*$'
        Invoke-ShellCommand $sh "show version"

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
    $hState = @{
        Transport = (New-SshShellTransport -Session $Session -Channel $oChannel -Columns $Columns -Rows $Rows); Prompt = $Prompt; NewLine = $NewLine
        PagerPattern = $PagerPattern; PagerResponse = $PagerResponse; Encoding = $Session.Encoding; TypeName = "PSSomeSshThings.Shell"
    }
    $oShell = New-ShellState @hState
    $oShell | Add-Member -NotePropertyName Session -NotePropertyValue $Session
    $oShell | Add-Member -NotePropertyName Channel -NotePropertyValue $oChannel
    if ($Prompt) {
        $oResult = Wait-ShellPattern -Shell $oShell -Pattern @($Prompt) -TimeoutSec $TimeoutSec -NoThrow
        if ($oResult.TimedOut) { Write-Warning "No prompt matching '$Prompt' within $TimeoutSec s; received: $($oResult.Output | Select-Object -Last 1)" }
        $oShell.InitialOutput = $oResult.Output
    } else {
        $oShell.InitialOutput = Read-ShellText -Shell $oShell -TimeoutSec ([Math]::Min($TimeoutSec, 5)) -IdleMs 800
    }
    return $oShell
}

function Invoke-SshShellCommand {
    <#
    .SYNOPSIS
        Runs a command in a shell and returns its output, without the echoed command and the prompt.

    .DESCRIPTION
        Sends the command, then waits for the prompt (regular expression anchored at the end, e.g.
        '#\s*$'). Pager prompts are answered automatically. An error is raised when the prompt does
        not come back within TimeoutSec.

    .PARAMETER Shell
        Shell (New-SshShell).

    .PARAMETER Command
        Command line.

    .PARAMETER Prompt
        Prompt pattern; the one of the shell by default.

    .PARAMETER TimeoutSec
        Maximum duration.

    .PARAMETER Raw
        Return the whole text (echo and prompt included) as a single string.

    .OUTPUTS
        System.String[] (output lines), or System.String with -Raw.

    .EXAMPLE
        $config = Invoke-SshShellCommand $sh "show running-config" -TimeoutSec 120

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Shell,
        [Parameter(Mandatory, Position = 1)]
        [AllowEmptyString()]
        [string]$Command,
        [string]$Prompt,
        [ValidateRange(1, 86400)]
        [int]$TimeoutSec = 60,
        [switch]$Raw
    )
    $sPrompt = if ($Prompt) { $Prompt } else { $Shell.Prompt }
    if (-not $sPrompt) { throw "Invoke-SshShellCommand needs a prompt pattern: New-SshShell -Prompt or -Prompt here." }
    # Whatever is still pending belongs to a previous output
    $null = Update-SshShellBuffer $Shell 0
    $Shell.Buffer.Length = 0
    Send-SshShell -Shell $Shell -Text $Command
    $oResult = Wait-SshShell -Shell $Shell -Pattern @($sPrompt) -TimeoutSec $TimeoutSec -NoThrow
    if ($oResult.TimedOut) {
        throw "Timeout ($TimeoutSec s) waiting for the prompt after '$Command'. Last output: $((($oResult.Output -split "`n") | Select-Object -Last 3) -join ' | ')"
    }
    if ($Raw) { return $oResult.Output }
    $aLines = [System.Collections.Generic.List[string]]@($oResult.Output -split "`n")
    # The echoed command is on the first line (sometimes after the previous prompt)
    if ($aLines.Count -gt 0 -and $Command -and $aLines[0].TrimEnd().EndsWith($Command.Trim())) { $aLines.RemoveAt(0) }
    elseif ($aLines.Count -gt 0 -and -not $Command -and -not $aLines[0].Trim()) { $aLines.RemoveAt(0) }
    # The last line holds the prompt
    if ($aLines.Count -gt 0) { $aLines.RemoveAt($aLines.Count - 1) }
    return [string[]]$aLines
}

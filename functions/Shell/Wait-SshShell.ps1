function Wait-SshShell {
    <#
    .SYNOPSIS
        Waits for one of several patterns in the output of a shell, answering some of them on the way (like expect).

    .DESCRIPTION
        The patterns are regular expressions, given as a list or as a dictionary name -> pattern. The
        first one to appear in the output wins (the earliest in the text). When a response is
        defined for it (-Response, name -> text, SecureString or scriptblock receiving the match), the
        response is sent and the wait goes on (like exp_continue); otherwise the wait ends and the
        result says which pattern matched.

    .PARAMETER Shell
        Shell (New-SshShell).

    .PARAMETER Pattern
        Patterns: string array, or ordered dictionary name -> regular expression.

    .PARAMETER Response
        Dictionary name -> answer for the patterns to answer automatically.

    .PARAMETER Until
        Names that end the wait even if a response is defined for them.

    .PARAMETER TimeoutSec
        Maximum wait.

    .PARAMETER MaxResponses
        Maximum number of automatic answers (protection against loops).

    .PARAMETER NoThrow
        Return a result with TimedOut = $true instead of raising an error on timeout.

    .OUTPUTS
        PSCustomObject: Name, Match, Output (text up to and including the match), Responses, TimedOut.

    .EXAMPLE
        Send-SshShell $sh "copy running-config startup-config"
        $r = Wait-SshShell $sh ([ordered]@{ Confirm = '\[confirm\]|\?\s*$'; Prompt = '#\s*$' }) -Response @{ Confirm = "" }

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Shell,
        [Parameter(Mandatory, Position = 1)]
        [object]$Pattern,
        [Parameter(Position = 2)]
        [System.Collections.IDictionary]$Response,
        [string[]]$Until,
        [ValidateRange(0, 86400)]
        [int]$TimeoutSec = 30,
        [ValidateRange(0, 10000)]
        [int]$MaxResponses = 10,
        [switch]$NoThrow
    )
    Assert-SshSession $Shell.Session
    $aPatterns = New-Object System.Collections.Generic.List[object]
    if ($Pattern -is [System.Collections.IDictionary]) {
        foreach ($sKey in $Pattern.Keys) { $aPatterns.Add([pscustomobject]@{ Name = [string]$sKey; Regex = (New-Object regex ([string]$Pattern[$sKey])) }) }
    } else {
        foreach ($sItem in @($Pattern)) { $aPatterns.Add([pscustomobject]@{ Name = [string]$sItem; Regex = (New-Object regex ([string]$sItem)) }) }
    }
    $oOutput = New-Object System.Text.StringBuilder
    $iResponses = 0
    $oWatch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $sBuffer = $Shell.Buffer.ToString()
        $oBest = $null; $oBestPattern = $null
        foreach ($oPattern in $aPatterns) {
            $oMatch = $oPattern.Regex.Match($sBuffer)
            if ($oMatch.Success -and ($null -eq $oBest -or $oMatch.Index -lt $oBest.Index)) { $oBest = $oMatch; $oBestPattern = $oPattern }
        }
        if ($null -ne $oBest) {
            $iEnd = $oBest.Index + $oBest.Length
            $null = $oOutput.Append($sBuffer.Substring(0, $iEnd))
            $null = $Shell.Buffer.Remove(0, $iEnd)
            $bAnswer = $null -ne $Response -and $Response.Contains($oBestPattern.Name) -and -not ($Until -contains $oBestPattern.Name)
            if ($bAnswer -and $iResponses -lt $MaxResponses) {
                $oAnswer = $Response[$oBestPattern.Name]
                if ($oAnswer -is [scriptblock]) { $oAnswer = & $oAnswer $oBest }
                Send-SshShell -Shell $Shell -Text $oAnswer
                $iResponses++
                continue
            }
            return [pscustomobject]@{ Name = $oBestPattern.Name; Match = $oBest.Value; Output = $oOutput.ToString(); Responses = $iResponses; TimedOut = $false }
        }
        $iLeft = $TimeoutSec * 1000 - [int]$oWatch.ElapsedMilliseconds
        if ($iLeft -le 0 -or $Shell.Channel.Closed) {
            $null = $oOutput.Append($Shell.Buffer.ToString())
            $Shell.Buffer.Length = 0
            $sReason = if ($Shell.Channel.Closed) { "the shell was closed" } else { "timeout ($TimeoutSec s)" }
            if (-not $NoThrow) { throw "Wait-SshShell: $sReason before any of: $(($aPatterns | ForEach-Object { $_.Name }) -join ', '). Last output: $((($oOutput.ToString() -split "`n") | Select-Object -Last 3) -join ' | ')" }
            return [pscustomobject]@{ Name = $null; Match = $null; Output = $oOutput.ToString(); Responses = $iResponses; TimedOut = $true }
        }
        $null = Update-SshShellBuffer $Shell ([Math]::Min($iLeft, 200))
    }
}

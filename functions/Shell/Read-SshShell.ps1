function Read-SshShell {
    <#
    .SYNOPSIS
        Reads the output of a shell: until a pattern appears, or until it stays silent.

    .DESCRIPTION
        With -Expect, waits until the cleaned output matches the regular expression (an error is
        raised after TimeoutSec). Without it, returns once no data has arrived for IdleMs (or after
        TimeoutSec). The text read is removed from the shell buffer.

    .PARAMETER Shell
        Shell (New-SshShell).

    .PARAMETER Expect
        Regular expression to wait for.

    .PARAMETER TimeoutSec
        Maximum wait.

    .PARAMETER IdleMs
        Silence that ends the reading without -Expect.

    .OUTPUTS
        System.String (cleaned text).

    .EXAMPLE
        Send-SshShell $sh "enable"; $null = Read-SshShell $sh -Expect '[Pp]assword:\s*$'

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Shell,
        [string]$Expect,
        [ValidateRange(0, 86400)]
        [int]$TimeoutSec = 30,
        [ValidateRange(10, 600000)]
        [int]$IdleMs = 500
    )
    Assert-SshSession $Shell.Session
    if ($Expect) {
        $oResult = Wait-SshShell -Shell $Shell -Pattern @($Expect) -TimeoutSec $TimeoutSec -NoThrow
        if ($oResult.TimedOut) { throw "Timeout ($TimeoutSec s) waiting for '$Expect'. Last output: $((($oResult.Output -split "`n") | Select-Object -Last 3) -join ' | ')" }
        return $oResult.Output
    }
    $oWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $oIdle = [System.Diagnostics.Stopwatch]::StartNew()
    while ($oWatch.ElapsedMilliseconds -lt $TimeoutSec * 1000 -and -not $Shell.Channel.Closed) {
        if ((Update-SshShellBuffer $Shell ([Math]::Min(100, $IdleMs))) -gt 0) { $oIdle.Restart() }
        elseif ($oIdle.ElapsedMilliseconds -ge $IdleMs) { break }
    }
    $sText = $Shell.Buffer.ToString()
    $Shell.Buffer.Length = 0
    return $sText
}

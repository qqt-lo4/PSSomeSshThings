function Update-SshShellBuffer {
    <#
    .SYNOPSIS
        Reads what the shell has sent, waiting up to WaitMs for something new (internal).

    .DESCRIPTION
        Decodes the channel output (a character cut between two packets is completed later), cleans it
        into the buffer and answers a pager prompt found at the end of the buffer.

    .PARAMETER Shell
        Shell (New-SshShell).

    .PARAMETER WaitMs
        Maximum wait for new data.

    .OUTPUTS
        System.Int32: number of bytes received.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Shell, [int]$WaitMs)
    $oChannel = $Shell.Channel
    if ($oChannel.Output.Length -eq 0 -and -not $oChannel.Closed) {
        $null = Invoke-SshPump $Shell.Session $WaitMs { $oChannel.Output.Length -gt 0 -or $oChannel.ErrorOutput.Length -gt 0 -or $oChannel.Closed }
    } else {
        $null = Invoke-SshPump $Shell.Session 0 $null
    }
    $aBytes = Join-CryptoBytes (Read-SshChannelBuffer $oChannel) (Read-SshChannelBuffer $oChannel -ErrorStream)
    if ($aBytes.Length -eq 0) { return 0 }
    $aChars = New-Object char[] ($Shell.Encoding.GetMaxCharCount($aBytes.Length))
    $iChars = $Shell.Decoder.GetChars($aBytes, 0, $aBytes.Length, $aChars, 0)
    Add-SshShellText $Shell (New-Object string ($aChars, 0, $iChars))
    if ($Shell.PagerPattern) {
        $sBuffer = $Shell.Buffer.ToString()
        $oPager = [regex]::Match($sBuffer, "($($Shell.PagerPattern))[ \t]*$")
        if ($oPager.Success) {
            $Shell.Buffer.Length = $oPager.Index
            $aResponse = $Shell.Encoding.GetBytes($Shell.PagerResponse)
            Send-SshChannelData $Shell.Session $oChannel $aResponse
        }
    }
    return $aBytes.Length
}

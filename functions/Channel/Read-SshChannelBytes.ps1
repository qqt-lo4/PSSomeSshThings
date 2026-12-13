function Read-SshChannelBytes {
    <#
    .SYNOPSIS
        Reads exactly Count bytes from the data of a channel, waiting for them if needed (internal).

    .DESCRIPTION
        The bytes not taken stay in the channel buffer for the next read.

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Channel.

    .PARAMETER Count
        Number of bytes.

    .PARAMETER TimeoutMs
        Maximum wait.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [int]$Count, [int]$TimeoutMs)
    $oOutput = $Channel.Output
    if ($oOutput.Length -lt $Count) {
        if (-not (Invoke-SshPump $Session $TimeoutMs { $oOutput.Length -ge $Count -or $Channel.Closed -or $Channel.Eof })) {
            throw "Timeout waiting for data from $($Session.ComputerName)."
        }
        if ($oOutput.Length -lt $Count) {
            $sError = $Session.Encoding.GetString($Channel.ErrorOutput.ToArray()).Trim()
            throw "The remote side closed the channel before sending the expected data.$(if ($sError) { " Error output: $sError" })"
        }
    }
    $aBuffer = $oOutput.GetBuffer()
    $iLength = [int]$oOutput.Length
    $aResult = New-Object byte[] $Count
    [System.Buffer]::BlockCopy($aBuffer, 0, $aResult, 0, $Count)
    $iLeft = $iLength - $Count
    if ($iLeft -gt 0) { [System.Buffer]::BlockCopy($aBuffer, $Count, $aBuffer, 0, $iLeft) }
    $oOutput.SetLength($iLeft)
    $oOutput.Position = $iLeft
    return ,$aResult
}

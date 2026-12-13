function Send-ScpFile {
    <#
    .SYNOPSIS
        Sends one file in an scp sink session (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        scp channel.

    .PARAMETER File
        Local file.

    .PARAMETER PreserveTimestamp
        Send the times first.

    .PARAMETER TimeoutMs
        Maximum wait for each answer.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [System.IO.FileInfo]$File, [bool]$PreserveTimestamp, [int]$TimeoutMs)
    $oEncoding = $Session.Encoding
    if ($PreserveTimestamp) {
        $sTimes = "T$(ConvertTo-SshUnixTime $File.LastWriteTimeUtc) 0 $(ConvertTo-SshUnixTime $File.LastAccessTimeUtc) 0`n"
        Send-SshChannelData $Session $Channel ($oEncoding.GetBytes($sTimes))
        Read-ScpAcknowledgement $Session $Channel $TimeoutMs
    }
    Send-SshChannelData $Session $Channel ($oEncoding.GetBytes("C0644 $($File.Length) $($File.Name)`n"))
    Read-ScpAcknowledgement $Session $Channel $TimeoutMs
    $oStream = [System.IO.File]::OpenRead($File.FullName)
    try {
        $aBuffer = New-Object byte[] 32768
        $lSent = 0
        # Write-Progress is slow (Windows PowerShell 5.1 above all): at most 4 updates per second
        $oProgress = [System.Diagnostics.Stopwatch]::StartNew()
        while (($iRead = $oStream.Read($aBuffer, 0, $aBuffer.Length)) -gt 0) {
            # Plain assignments: an if used as an expression would enumerate the array byte by byte
            if ($iRead -eq $aBuffer.Length) { $aChunk = $aBuffer } else { $aChunk = Get-CryptoSubBytes $aBuffer 0 $iRead }
            Send-SshChannelData $Session $Channel $aChunk $TimeoutMs
            $lSent += $iRead
            if ($File.Length -gt 1048576 -and $oProgress.ElapsedMilliseconds -ge 250) { $oProgress.Restart(); Write-Progress -Activity "scp upload" -Status $File.Name -PercentComplete ([int]($lSent * 100 / $File.Length)) }
        }
    } finally {
        $oStream.Dispose()
        if ($File.Length -gt 1048576) { Write-Progress -Activity "scp upload" -Completed }
    }
    Send-SshChannelData $Session $Channel ([byte[]]@(0))
    Read-ScpAcknowledgement $Session $Channel $TimeoutMs
}

function Send-SftpStream {
    <#
    .SYNOPSIS
        Writes a local stream to a remote file, several requests in flight (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Stream
        Source stream.

    .PARAMETER Path
        Absolute remote path.

    .PARAMETER Append
        Write after the current end of the remote file instead of replacing it.

    .PARAMETER Activity
        Progress bar text, or empty.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [System.IO.Stream]$Stream, [string]$Path, [bool]$Append, [string]$Activity)
    $iFlags = if ($Append) { 0x2 -bor 0x8 } else { 0x2 -bor 0x8 -bor 0x10 }
    $aHandle = Open-SftpFile $Sftp $Path $iFlags
    $lOffset = 0
    if ($Append) {
        $oStat = New-SftpRequest $Sftp 8
        Write-SshString $oStat.Writer $aHandle
        $aResponse = Invoke-SftpRequest $Sftp $oStat
        if ($aResponse[0] -eq 105) { $lOffset = [long](Read-SftpAttributes (New-SshReader $aResponse 5)).Size }
    }
    $oPending = New-Object System.Collections.Generic.Queue[long]
    $aBuffer = New-Object byte[] 32000
    $lTotal = if ($Stream.CanSeek) { $Stream.Length } else { 0 }
    $lDone = 0
    # Write-Progress is slow (Windows PowerShell 5.1 above all): at most 4 updates per second
    $oProgress = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        while ($true) {
            $iRead = $Stream.Read($aBuffer, 0, $aBuffer.Length)
            if ($iRead -le 0) { break }
            $oRequest = New-SftpRequest $Sftp 6
            Write-SshString $oRequest.Writer $aHandle
            Write-SshUInt64 $oRequest.Writer $lOffset
            Write-SshUInt32 $oRequest.Writer $iRead
            $oRequest.Writer.Write($aBuffer, 0, $iRead)
            Send-SftpPacket $Sftp $oRequest.Writer.ToArray()
            $oPending.Enqueue($oRequest.Id)
            $lOffset += $iRead
            $lDone += $iRead
            while ($oPending.Count -ge $Sftp.MaxRequests) { Assert-SftpOk (Wait-SftpResponse $Sftp $oPending.Dequeue()) "writing '$Path'" }
            if ($Activity -and $lTotal -gt 0 -and $oProgress.ElapsedMilliseconds -ge 250) { $oProgress.Restart(); Write-Progress -Activity $Activity -Status $Path -PercentComplete ([int]($lDone * 100 / $lTotal)) }
        }
        while ($oPending.Count -gt 0) { Assert-SftpOk (Wait-SftpResponse $Sftp $oPending.Dequeue()) "writing '$Path'" }
    } finally {
        if ($Activity) { Write-Progress -Activity $Activity -Completed }
        Close-SftpHandle $Sftp $aHandle "'$Path'"
    }
}

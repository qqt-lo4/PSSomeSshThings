function Receive-SftpStream {
    <#
    .SYNOPSIS
        Reads a remote file into a local stream, several requests in flight (internal).

    .DESCRIPTION
        Data is written at its offset, so answers may arrive in any order; a short read is completed
        with a new request.

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Absolute remote path.

    .PARAMETER Stream
        Destination stream (seekable).

    .PARAMETER Activity
        Progress bar text, or empty.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [string]$Path, [System.IO.Stream]$Stream, [string]$Activity)
    $aHandle = Open-SftpFile $Sftp $Path 0x1
    $iChunk = 32000
    $lSize = 0
    $oStat = New-SftpRequest $Sftp 8
    Write-SshString $oStat.Writer $aHandle
    $aStat = Invoke-SftpRequest $Sftp $oStat
    if ($aStat[0] -eq 105) { $lSize = [long](Read-SftpAttributes (New-SshReader $aStat 5)).Size }
    $oPending = New-Object System.Collections.Generic.Queue[object]
    $lNext = 0
    $bEof = $false
    $lDone = 0
    # Write-Progress is slow (Windows PowerShell 5.1 above all): at most 4 updates per second
    $oProgress = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        while ($true) {
            while (-not $bEof -and $oPending.Count -lt $Sftp.MaxRequests) {
                $oRequest = New-SftpRequest $Sftp 5
                Write-SshString $oRequest.Writer $aHandle
                Write-SshUInt64 $oRequest.Writer $lNext
                Write-SshUInt32 $oRequest.Writer $iChunk
                Send-SftpPacket $Sftp $oRequest.Writer.ToArray()
                $oPending.Enqueue([pscustomobject]@{ Id = $oRequest.Id; Offset = $lNext; Length = $iChunk })
                $lNext += $iChunk
                if ($lSize -gt 0 -and $lNext -ge $lSize + $iChunk) { break }
            }
            if ($oPending.Count -eq 0) { break }
            $oItem = $oPending.Dequeue()
            $aResponse = Wait-SftpResponse $Sftp $oItem.Id
            if ($aResponse[0] -eq 103) {
                $aData = Read-SshBytes (New-SshReader $aResponse 5)
                $Stream.Position = $oItem.Offset
                $Stream.Write($aData, 0, $aData.Length)
                $lDone += $aData.Length
                if ($aData.Length -gt 0 -and $aData.Length -lt $oItem.Length -and ($lSize -eq 0 -or $oItem.Offset + $aData.Length -lt $lSize)) {
                    # Short read: ask for the rest of this block
                    $oRequest = New-SftpRequest $Sftp 5
                    Write-SshString $oRequest.Writer $aHandle
                    Write-SshUInt64 $oRequest.Writer ($oItem.Offset + $aData.Length)
                    Write-SshUInt32 $oRequest.Writer ($oItem.Length - $aData.Length)
                    Send-SftpPacket $Sftp $oRequest.Writer.ToArray()
                    $oPending.Enqueue([pscustomobject]@{ Id = $oRequest.Id; Offset = $oItem.Offset + $aData.Length; Length = $oItem.Length - $aData.Length })
                }
                if ($Activity -and $lSize -gt 0 -and $oProgress.ElapsedMilliseconds -ge 250) { $oProgress.Restart(); Write-Progress -Activity $Activity -Status $Path -PercentComplete ([int]([Math]::Min(100, $lDone * 100 / $lSize))) }
            } else {
                $oStatus = Get-SftpStatus $aResponse
                if ($null -ne $oStatus -and $oStatus.Code -eq 1) { $bEof = $true; continue }
                Assert-SftpOk $aResponse "reading '$Path'"
            }
        }
    } finally {
        if ($Activity) { Write-Progress -Activity $Activity -Completed }
        Close-SftpHandle $Sftp $aHandle "'$Path'"
    }
}

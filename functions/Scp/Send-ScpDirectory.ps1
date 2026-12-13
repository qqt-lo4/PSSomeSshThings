function Send-ScpDirectory {
    <#
    .SYNOPSIS
        Sends a folder and its content in an scp sink session (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        scp channel.

    .PARAMETER Directory
        Local folder.

    .PARAMETER PreserveTimestamp
        Send the times.

    .PARAMETER TimeoutMs
        Maximum wait for each answer.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [System.IO.DirectoryInfo]$Directory, [bool]$PreserveTimestamp, [int]$TimeoutMs)
    $oEncoding = $Session.Encoding
    if ($PreserveTimestamp) {
        Send-SshChannelData $Session $Channel ($oEncoding.GetBytes("T$(ConvertTo-SshUnixTime $Directory.LastWriteTimeUtc) 0 $(ConvertTo-SshUnixTime $Directory.LastAccessTimeUtc) 0`n"))
        Read-ScpAcknowledgement $Session $Channel $TimeoutMs
    }
    Send-SshChannelData $Session $Channel ($oEncoding.GetBytes("D0755 0 $($Directory.Name)`n"))
    Read-ScpAcknowledgement $Session $Channel $TimeoutMs
    foreach ($oChild in $Directory.GetFileSystemInfos()) {
        if ($oChild -is [System.IO.DirectoryInfo]) { Send-ScpDirectory $Session $Channel $oChild $PreserveTimestamp $TimeoutMs }
        else { Send-ScpFile $Session $Channel $oChild $PreserveTimestamp $TimeoutMs }
    }
    Send-SshChannelData $Session $Channel ($oEncoding.GetBytes("E`n"))
    Read-ScpAcknowledgement $Session $Channel $TimeoutMs
}

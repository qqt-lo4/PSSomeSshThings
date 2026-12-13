function Read-SshChannelLine {
    <#
    .SYNOPSIS
        Reads a line ending with LF from the data of a channel (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Channel
        Channel.

    .PARAMETER TimeoutMs
        Maximum wait.

    .OUTPUTS
        System.String (without the line feed).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [int]$TimeoutMs)
    $oLine = New-Object System.IO.MemoryStream
    while ($true) {
        $iByte = (Read-SshChannelBytes $Session $Channel 1 $TimeoutMs)[0]
        if ($iByte -eq 10) { break }
        $oLine.WriteByte($iByte)
        if ($oLine.Length -gt 65536) { throw "Line too long in the remote protocol." }
    }
    return $Session.Encoding.GetString($oLine.ToArray())
}

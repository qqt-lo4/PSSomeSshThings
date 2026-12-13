function Read-SshChannelBuffer {
    <#
    .SYNOPSIS
        Takes the bytes received on a channel so far (stdout or stderr) and empties the buffer (internal).

    .PARAMETER Channel
        Channel.

    .PARAMETER ErrorStream
        Take the extended data (stderr) instead of the data.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Channel, [switch]$ErrorStream)
    $oBuffer = if ($ErrorStream) { $Channel.ErrorOutput } else { $Channel.Output }
    $aBytes = $oBuffer.ToArray()
    $oBuffer.SetLength(0)
    return ,$aBytes
}

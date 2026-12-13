function New-SshWriter {
    <#
    .SYNOPSIS
        Creates a buffer to build an SSH message (internal).

    .DESCRIPTION
        Returns a System.IO.MemoryStream; the Write-Ssh* functions append SSH encoded values to it
        (RFC 4251 section 5), and ToArray() gives the message.

    .PARAMETER MessageType
        Optional message number written as the first byte.

    .OUTPUTS
        System.IO.MemoryStream

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([int]$MessageType = -1)
    $oWriter = New-Object System.IO.MemoryStream
    if ($MessageType -ge 0) { $oWriter.WriteByte([byte]$MessageType) }
    return ,$oWriter
}

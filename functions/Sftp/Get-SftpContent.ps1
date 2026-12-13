function Get-SftpContent {
    <#
    .SYNOPSIS
        Reads the content of a remote file, as text or bytes.

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote file.

    .PARAMETER AsByteStream
        Return the bytes instead of text.

    .PARAMETER Encoding
        Text encoding (the one of the session by default).

    .OUTPUTS
        System.String, or System.Byte[] with -AsByteStream.

    .EXAMPLE
        Get-SftpContent $sf /etc/hostname

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string]$Path,
        [switch]$AsByteStream,
        [System.Text.Encoding]$Encoding
    )
    $oStream = New-Object System.IO.MemoryStream
    Receive-SftpStream $Sftp (Resolve-SftpPath $Sftp $Path) $oStream ""
    $aBytes = $oStream.ToArray()
    if ($AsByteStream) { return ,$aBytes }
    if ($null -eq $Encoding) { $Encoding = $Sftp.Session.Encoding }
    return $Encoding.GetString($aBytes)
}

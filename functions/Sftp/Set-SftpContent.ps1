function Set-SftpContent {
    <#
    .SYNOPSIS
        Writes text or bytes to a remote file (created or replaced; -Append to add at the end).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote file.

    .PARAMETER Value
        Text, lines (joined with LF) or bytes.

    .PARAMETER Append
        Add at the end of the file.

    .PARAMETER NoNewline
        Do not add a line feed after the text.

    .PARAMETER Encoding
        Text encoding (the one of the session by default, UTF-8 without BOM).

    .EXAMPLE
        Set-SftpContent $sf /etc/motd "Maintenance on Sunday"

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string]$Path,
        [Parameter(Mandatory, Position = 2)][AllowEmptyString()][AllowEmptyCollection()][object]$Value,
        [switch]$Append,
        [switch]$NoNewline,
        [System.Text.Encoding]$Encoding
    )
    if ($null -eq $Encoding) { $Encoding = $Sftp.Session.Encoding }
    if ($Value -is [byte[]]) {
        $aBytes = $Value
    } else {
        $sText = @($Value) -join "`n"
        if (-not $NoNewline) { $sText += "`n" }
        $aBytes = $Encoding.GetBytes($sText)
    }
    $oStream = New-Object System.IO.MemoryStream (,[byte[]]$aBytes)
    Send-SftpStream $Sftp $oStream (Resolve-SftpPath $Sftp $Path) ([bool]$Append) ""
}

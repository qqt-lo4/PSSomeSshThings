function Resolve-SftpPath {
    <#
    .SYNOPSIS
        Makes a remote path absolute against the current location (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Absolute or relative remote path (current location when empty).

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [string]$Path)
    if (-not $Path -or $Path -eq ".") { return $Sftp.Location }
    $sPath = $Path.Replace("\", "/")
    if ($sPath.StartsWith("/")) { return $sPath }
    if ($sPath -match '^[A-Za-z]:') { return $sPath }
    return (Join-SftpPath $Sftp.Location $sPath)
}

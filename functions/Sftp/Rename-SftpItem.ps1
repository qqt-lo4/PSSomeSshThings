function Rename-SftpItem {
    <#
    .SYNOPSIS
        Renames or moves a remote item; -Force replaces an existing destination.

    .DESCRIPTION
        When the destination is an existing folder, the item is moved into it. To replace a file, the
        OpenSSH extension posix-rename is used when available (atomic), otherwise the destination
        is deleted first.

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Remote item.

    .PARAMETER Destination
        New path or folder.

    .PARAMETER Force
        Replace an existing file.

    .EXAMPLE
        Rename-SftpItem $sf /tmp/upload.part /data/report.csv -Force

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)][object]$Sftp,
        [Parameter(Mandatory, Position = 1)][string]$Path,
        [Parameter(Mandatory, Position = 2)][string]$Destination,
        [switch]$Force
    )
    $sSource = Resolve-SftpPath $Sftp $Path
    $sTarget = Resolve-SftpPath $Sftp $Destination
    $hTarget = Get-SftpAttributesInternal $Sftp $sTarget $false
    if ($null -ne $hTarget -and (ConvertTo-SftpItem $sTarget $hTarget $null).IsDirectory) {
        $sTarget = Join-SftpPath $sTarget ($sSource.Substring($sSource.LastIndexOf("/") + 1))
        $hTarget = Get-SftpAttributesInternal $Sftp $sTarget $false
    }
    if ($null -ne $hTarget) {
        if (-not $Force) { throw "SFTP: '$sTarget' already exists (use -Force)." }
        if ($Sftp.Extensions.ContainsKey("posix-rename@openssh.com")) {
            $oRequest = New-SftpRequest $Sftp 200
            Write-SshString $oRequest.Writer "posix-rename@openssh.com"
            Write-SshString $oRequest.Writer $sSource $Sftp.Session.Encoding
            Write-SshString $oRequest.Writer $sTarget $Sftp.Session.Encoding
            Assert-SftpOk (Invoke-SftpRequest $Sftp $oRequest) "renaming '$sSource' to '$sTarget'"
            return
        }
        Invoke-SftpPathRequest $Sftp 13 @($sTarget) $null $false "deleting '$sTarget'"
    }
    Invoke-SftpPathRequest $Sftp 18 @($sSource, $sTarget) $null $false "renaming '$sSource' to '$sTarget'"
}

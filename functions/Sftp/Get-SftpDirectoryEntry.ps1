function Get-SftpDirectoryEntry {
    <#
    .SYNOPSIS
        Lists the content of a remote folder (OPENDIR / READDIR), without "." and ".." (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Path
        Absolute remote folder.

    .OUTPUTS
        PSCustomObject[] (PSSomeSshThings.SftpItem).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [string]$Path)
    $oEncoding = $Sftp.Session.Encoding
    $oRequest = New-SftpRequest $Sftp 11
    Write-SshString $oRequest.Writer $Path $oEncoding
    $aHandle = Get-SftpHandle (Invoke-SftpRequest $Sftp $oRequest) "opening the folder '$Path'"
    $aItems = New-Object System.Collections.Generic.List[object]
    try {
        while ($true) {
            $oRead = New-SftpRequest $Sftp 12
            Write-SshString $oRead.Writer $aHandle
            $aResponse = Invoke-SftpRequest $Sftp $oRead
            if ($aResponse[0] -ne 104) {
                $oStatus = Get-SftpStatus $aResponse
                if ($null -ne $oStatus -and $oStatus.Code -eq 1) { break }
                Assert-SftpOk $aResponse "reading the folder '$Path'"
            }
            $oReader = New-SshReader $aResponse 5
            $iCount = Read-SshUInt32 $oReader
            for ($i = 0; $i -lt $iCount; $i++) {
                $sName = Read-SshText $oReader $oEncoding
                $sLong = Read-SshText $oReader $oEncoding
                $hAttributes = Read-SftpAttributes $oReader
                if ($sName -in ".", "..") { continue }
                $aItems.Add((ConvertTo-SftpItem (Join-SftpPath $Path $sName) $hAttributes $sLong))
            }
        }
    } finally {
        Close-SftpHandle $Sftp $aHandle "the folder '$Path'"
    }
    return $aItems.ToArray()
}

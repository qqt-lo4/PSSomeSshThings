function New-SftpRequest {
    <#
    .SYNOPSIS
        Starts an SFTP request with a new request id (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Type
        Request type.

    .OUTPUTS
        PSCustomObject: Id, Writer.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [int]$Type)
    $iId = $Sftp.NextId
    $Sftp.NextId = ($Sftp.NextId + 1) % 2147483647
    $oWriter = New-SshWriter $Type
    Write-SshUInt32 $oWriter $iId
    return [pscustomobject]@{ Id = $iId; Writer = $oWriter }
}

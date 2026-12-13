function Assert-SftpOk {
    <#
    .SYNOPSIS
        Raises an error unless the answer is STATUS OK (internal).

    .PARAMETER Response
        Answer.

    .PARAMETER Context
        Description of the operation, for the message.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([byte[]]$Response, [string]$Context)
    $oStatus = Get-SftpStatus $Response
    if ($null -eq $oStatus) { throw "SFTP: unexpected answer (message $($Response[0])) for $Context." }
    if ($oStatus.Code -ne 0) { throw "SFTP: $Context failed: $($oStatus.Message) (code $($oStatus.Code))." }
}

function Get-SftpHandle {
    <#
    .SYNOPSIS
        Reads the handle of an OPEN / OPENDIR answer (internal).

    .PARAMETER Response
        Answer.

    .PARAMETER Context
        Description of the operation, for the message.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([byte[]]$Response, [string]$Context)
    if ($Response[0] -eq 102) { return ,(Read-SshBytes (New-SshReader $Response 5)) }
    Assert-SftpOk $Response $Context
    throw "SFTP: no handle returned for $Context."
}

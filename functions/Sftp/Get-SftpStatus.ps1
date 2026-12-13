function Get-SftpStatus {
    <#
    .SYNOPSIS
        Reads a STATUS answer (internal).

    .PARAMETER Response
        Answer.

    .OUTPUTS
        PSCustomObject: Code, Message; $null when the answer is not a STATUS.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([byte[]]$Response)
    if ($Response[0] -ne 101) { return $null }
    $oReader = New-SshReader $Response 5
    $iCode = [int](Read-SshUInt32 $oReader)
    $sMessage = if ($oReader.Position -lt $Response.Length) { Read-SshText $oReader } else { "" }
    if (-not $sMessage) {
        $sMessage = @("OK", "end of file", "no such file", "permission denied", "failure", "bad message", "no connection", "connection lost", "operation not supported")[[Math]::Min($iCode, 8)]
    }
    return [pscustomobject]@{ Code = $iCode; Message = $sMessage }
}

function New-SftpSession {
    <#
    .SYNOPSIS
        Opens an SFTP (version 3) session over an SSH session.

    .PARAMETER Session
        SSH session (New-SshSession).

    .PARAMETER TimeoutSec
        Maximum wait for each answer of the server.

    .PARAMETER MaxRequests
        Requests sent ahead during transfers (the throughput grows with it).

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.Sftp): Location, Version, Extensions.

    .EXAMPLE
        $sf = New-SftpSession $s; Get-SftpChildItem $sf /var/log

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Session,
        [ValidateRange(1, 3600)]
        [int]$TimeoutSec = 30,
        [ValidateRange(1, 64)]
        [int]$MaxRequests = 16
    )
    Assert-SshSession $Session
    $oChannel = Open-SshChannel $Session $Session.Options.TimeoutMs
    $oData = New-SshWriter
    Write-SshString $oData "sftp"
    if (-not (Send-SshChannelRequest $Session $oChannel "subsystem" $oData.ToArray() $true $Session.Options.TimeoutMs)) {
        Close-SshChannel $Session $oChannel 2000
        throw "The server does not offer the SFTP subsystem."
    }
    $oSftp = [pscustomobject]@{
        PSTypeName = "PSSomeSshThings.Sftp"
        Session = $Session; Channel = $oChannel; Version = 0; Extensions = @{}
        NextId = 1; Location = "/"; TimeoutMs = $TimeoutSec * 1000; MaxRequests = $MaxRequests
        Responses = @{}
    }
    $oInit = New-SshWriter 1
    Write-SshUInt32 $oInit 3
    Send-SftpPacket $oSftp $oInit.ToArray()
    $aVersion = Receive-SftpPacket $oSftp
    if ($aVersion[0] -ne 2) { throw "Invalid SFTP answer (message $($aVersion[0]))." }
    $oReader = New-SshReader $aVersion 1
    $oSftp.Version = [int](Read-SshUInt32 $oReader)
    while ($oReader.Position -lt $aVersion.Length) { $oSftp.Extensions[(Read-SshText $oReader)] = Read-SshText $oReader }
    $oSftp.Location = Invoke-SftpRealPath $oSftp "."
    return $oSftp
}

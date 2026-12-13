function Wait-SftpResponse {
    <#
    .SYNOPSIS
        Waits for the answer to a request; answers to other requests are kept aside (internal).

    .PARAMETER Sftp
        SFTP session.

    .PARAMETER Id
        Request id.

    .OUTPUTS
        System.Byte[] (answer).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Sftp, [long]$Id)
    while (-not $Sftp.Responses.ContainsKey($Id)) {
        $aPacket = Receive-SftpPacket $Sftp
        $oReader = New-SshReader $aPacket 1
        $Sftp.Responses[(Read-SshUInt32 $oReader)] = $aPacket
    }
    $aResponse = $Sftp.Responses[$Id]
    $Sftp.Responses.Remove($Id)
    return ,$aResponse
}

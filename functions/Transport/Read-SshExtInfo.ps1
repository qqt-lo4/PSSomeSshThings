function Read-SshExtInfo {
    <#
    .SYNOPSIS
        Reads an EXT_INFO message (RFC 8308) and records server-sig-algs (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Payload
        EXT_INFO message.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [byte[]]$Payload)
    $oReader = New-SshReader $Payload 1
    $iCount = Read-SshUInt32 $oReader
    for ($i = 0; $i -lt $iCount; $i++) {
        $sName = Read-SshText $oReader
        $aValue = Read-SshBytes $oReader
        $Session.Extensions[$sName] = [System.Text.Encoding]::ASCII.GetString($aValue)
        if ($sName -eq "server-sig-algs") {
            $Session.ServerSignatureAlgorithms = @($Session.Extensions[$sName] -split ",")
            Write-Verbose "Server signature algorithms: $($Session.Extensions[$sName])"
        }
    }
}

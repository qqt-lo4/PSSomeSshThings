function New-SshExchangeHashWriter {
    <#
    .SYNOPSIS
        Starts the data of the exchange hash: V_C, V_S, I_C, I_S, K_S (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER ClientKexInit
        Client KEXINIT.

    .PARAMETER ServerKexInit
        Server KEXINIT.

    .PARAMETER HostKeyBlob
        Server host key K_S.

    .OUTPUTS
        System.IO.MemoryStream

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [byte[]]$ClientKexInit, [byte[]]$ServerKexInit, [byte[]]$HostKeyBlob)
    $oWriter = New-SshWriter
    Write-SshString $oWriter $script:SshClientVersion ([System.Text.Encoding]::ASCII)
    Write-SshString $oWriter $Session.ServerVersion ([System.Text.Encoding]::ASCII)
    Write-SshString $oWriter $ClientKexInit
    Write-SshString $oWriter $ServerKexInit
    Write-SshString $oWriter $HostKeyBlob
    return ,$oWriter
}

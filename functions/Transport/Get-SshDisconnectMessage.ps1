function Get-SshDisconnectMessage {
    <#
    .SYNOPSIS
        Turns a DISCONNECT message into an error text and marks the session as closed (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Payload
        DISCONNECT message.

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [byte[]]$Payload)
    $Session.Connected = $false
    $oReader = New-SshReader $Payload 1
    $iCode = Read-SshUInt32 $oReader
    $sText = try { Read-SshText $oReader } catch { "" }
    return "Disconnected by $($Session.ComputerName) (reason $iCode): $sText"
}

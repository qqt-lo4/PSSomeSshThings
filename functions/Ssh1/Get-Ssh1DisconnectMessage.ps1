function Get-Ssh1DisconnectMessage {
    <#
    .SYNOPSIS
        Turns an SSH-1 DISCONNECT message into a text and closes the session (internal).

    .PARAMETER Session
        SSH session (protocol 1).

    .PARAMETER Payload
        DISCONNECT message (type 1, reason string).

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [byte[]]$Payload)
    $sText = try { Read-SshText (New-SshReader $Payload 1) } catch { "" }
    Close-SshTransport $Session
    return "Disconnected by $($Session.ComputerName): $sText"
}

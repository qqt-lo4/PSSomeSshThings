function Invoke-Ssh1Authentication {
    <#
    .SYNOPSIS
        Authenticates the user on an SSH-1 server with a password (internal).

    .DESCRIPTION
        Sends the user name; the server accepts it at once when no authentication is needed,
        otherwise the password is sent (encrypted by the session, like the rest of the traffic).

    .PARAMETER Session
        SSH session (protocol 1).

    .PARAMETER UserName
        User name.

    .PARAMETER Password
        Password (SecureString), or $null.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [string]$UserName, [System.Security.SecureString]$Password)
    $oWriter = New-SshWriter 4
    Write-SshString $oWriter $UserName
    Send-Ssh1Packet $Session $oWriter.ToArray()
    $aReply = Receive-Ssh1Message $Session
    if ($aReply[0] -eq 1) { throw (Get-Ssh1DisconnectMessage $Session $aReply) }
    if ($aReply[0] -eq 14) { Write-Verbose "SSH-1: no authentication needed for '$UserName'."; return }
    if ($aReply[0] -ne 15) { throw "SSH-1 protocol error during authentication (message $($aReply[0]))." }
    $sMethods = $Session.Ssh1.ServerAuthentications -join ', '
    if ($null -eq $Password) { throw "SSH-1 sessions support only password authentication: give -Credential. Methods accepted by $($Session.ComputerName): $sMethods." }
    if ($Session.Ssh1.ServerAuthentications -notcontains "password") { throw "$($Session.ComputerName) does not accept SSH-1 password authentication (methods: $sMethods)." }
    $oWriter = New-SshWriter 9
    Write-SshString $oWriter ([System.Net.NetworkCredential]::new("", $Password).Password)
    Send-Ssh1Packet $Session $oWriter.ToArray()
    $aReply = Receive-Ssh1Message $Session
    if ($aReply[0] -eq 1) { throw (Get-Ssh1DisconnectMessage $Session $aReply) }
    if ($aReply[0] -ne 14) { throw "Authentication failed for '$UserName' on $($Session.ComputerName) (SSH-1, password)." }
}

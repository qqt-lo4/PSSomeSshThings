function New-SshAuthRequest {
    <#
    .SYNOPSIS
        Starts a USERAUTH_REQUEST message: user, service "ssh-connection", method (internal).

    .PARAMETER UserName
        User name.

    .PARAMETER Method
        Authentication method.

    .OUTPUTS
        System.IO.MemoryStream

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string]$UserName, [string]$Method)
    $oWriter = New-SshWriter 50
    Write-SshString $oWriter $UserName
    Write-SshString $oWriter "ssh-connection"
    Write-SshString $oWriter $Method
    return ,$oWriter
}

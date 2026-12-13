function Invoke-SshAuthPassword {
    <#
    .SYNOPSIS
        Password authentication (RFC 4252 section 8) (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER UserName
        User name.

    .PARAMETER Password
        Password.

    .OUTPUTS
        PSCustomObject (see Send-SshAuthRequest).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [string]$UserName, [System.Security.SecureString]$Password)
    $oWriter = New-SshAuthRequest $UserName "password"
    Write-SshBoolean $oWriter $false
    Write-SshString $oWriter ([System.Net.NetworkCredential]::new("", $Password).Password)
    $oResult = Send-SshAuthRequest $Session $oWriter
    if ($null -ne $oResult.Reply) {
        $oReader = New-SshReader $oResult.Reply 1
        throw "The server asks to change the password of '$UserName': $(Read-SshText $oReader). Change it with an interactive client first."
    }
    return $oResult
}

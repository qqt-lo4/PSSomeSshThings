function Invoke-SshAuthPublicKey {
    <#
    .SYNOPSIS
        Public key authentication (RFC 4252 section 7), signature sent directly (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER UserName
        User name.

    .PARAMETER Key
        SSH key.

    .PARAMETER Algorithm
        Signature algorithm.

    .OUTPUTS
        PSCustomObject (see Send-SshAuthRequest).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [string]$UserName, $Key, [string]$Algorithm)
    $oSigned = New-SshWriter
    Write-SshString $oSigned $Session.SessionId
    Write-SshByte $oSigned 50
    Write-SshString $oSigned $UserName
    Write-SshString $oSigned "ssh-connection"
    Write-SshString $oSigned "publickey"
    Write-SshBoolean $oSigned $true
    Write-SshString $oSigned $Algorithm
    Write-SshString $oSigned $Key.PublicKeyBlob
    $aSignature = New-SshUserSignature -Key $Key -Data $oSigned.ToArray() -Algorithm $Algorithm

    $oWriter = New-SshAuthRequest $UserName "publickey"
    Write-SshBoolean $oWriter $true
    Write-SshString $oWriter $Algorithm
    Write-SshString $oWriter $Key.PublicKeyBlob
    Write-SshString $oWriter $aSignature
    return (Send-SshAuthRequest $Session $oWriter)
}

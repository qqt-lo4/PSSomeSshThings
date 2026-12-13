function Invoke-SshUserAuthentication {
    <#
    .SYNOPSIS
        Authenticates the user (RFC 4252): public key, password, keyboard-interactive (internal).

    .DESCRIPTION
        Starts with "none" to learn the methods the server accepts, then tries, in order: the public
        key (when given), keyboard-interactive with the custom handler (when given), password, and
        keyboard-interactive answered with the password (servers using PAM or one-time passwords).
        A pre-login banner is kept in Session.Banner and shown with -Verbose.

    .PARAMETER Session
        SSH session.

    .PARAMETER UserName
        User name.

    .PARAMETER Password
        Password (SecureString), or $null.

    .PARAMETER Key
        SSH key (Import-SshKey), or $null.

    .PARAMETER KeyboardInteractiveHandler
        Scriptblock answering keyboard-interactive prompts, or $null.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [string]$UserName, [System.Security.SecureString]$Password, $Key, [scriptblock]$KeyboardInteractiveHandler)
    $oWriter = New-SshWriter 5
    Write-SshString $oWriter "ssh-userauth"
    Send-SshPacket $Session $oWriter.ToArray()
    $aReply = Receive-SshMessage $Session
    if ($aReply[0] -ne 6) { throw "The server refused the authentication service (message $($aReply[0]))." }

    $oResult = Send-SshAuthRequest $Session (New-SshAuthRequest $UserName "none")
    if ($oResult.Success) { return }
    $aAllowed = $oResult.Methods
    $aTried = New-Object System.Collections.Generic.List[string]

    if ($null -ne $Key -and $aAllowed -contains "publickey") {
        foreach ($sAlgorithm in (Get-SshUserKeyAlgorithms $Session $Key)) {
            $aTried.Add("publickey ($sAlgorithm)")
            $oResult = Invoke-SshAuthPublicKey $Session $UserName $Key $sAlgorithm
            if ($oResult.Success) { return }
            $aAllowed = $oResult.Methods
            if ($oResult.Partial) { break }
        }
    }
    if ($null -ne $KeyboardInteractiveHandler -and $aAllowed -contains "keyboard-interactive") {
        $aTried.Add("keyboard-interactive (handler)")
        $oResult = Invoke-SshAuthKeyboardInteractive $Session $UserName $KeyboardInteractiveHandler $null
        if ($oResult.Success) { return }
        $aAllowed = $oResult.Methods
    }
    if ($null -ne $Password -and $aAllowed -contains "password") {
        $aTried.Add("password")
        $oResult = Invoke-SshAuthPassword $Session $UserName $Password
        if ($oResult.Success) { return }
        $aAllowed = $oResult.Methods
    }
    if ($null -ne $Password -and $aAllowed -contains "keyboard-interactive") {
        $aTried.Add("keyboard-interactive (password)")
        $oResult = Invoke-SshAuthKeyboardInteractive $Session $UserName $null $Password
        if ($oResult.Success) { return }
        $aAllowed = $oResult.Methods
    }
    $sTried = if ($aTried.Count -gt 0) { $aTried -join ", " } else { "none (no usable credential given)" }
    throw "Authentication failed for '$UserName' on $($Session.ComputerName). Methods tried: $sTried. Methods accepted by the server: $($aAllowed -join ', ')."
}

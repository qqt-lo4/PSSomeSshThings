function Invoke-SshAuthKeyboardInteractive {
    <#
    .SYNOPSIS
        Keyboard-interactive authentication (RFC 4256) (internal).

    .DESCRIPTION
        Each INFO_REQUEST is answered by the handler (scriptblock receiving Name, Instruction and the
        prompts: objects with Prompt and Echo; it returns one answer per prompt, string or
        SecureString). Without handler, the password answers the prompts.

    .PARAMETER Session
        SSH session.

    .PARAMETER UserName
        User name.

    .PARAMETER Handler
        Scriptblock, or $null.

    .PARAMETER Password
        Password used without handler.

    .OUTPUTS
        PSCustomObject (see Send-SshAuthRequest).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [string]$UserName, [scriptblock]$Handler, [System.Security.SecureString]$Password)
    $oWriter = New-SshAuthRequest $UserName "keyboard-interactive"
    Write-SshString $oWriter ""
    Write-SshString $oWriter ""
    $oResult = Send-SshAuthRequest $Session $oWriter
    for ($iRound = 0; $null -ne $oResult.Reply; $iRound++) {
        if ($iRound -ge 20) { throw "Too many keyboard-interactive rounds." }
        $oReader = New-SshReader $oResult.Reply 1
        $sName = Read-SshText $oReader
        $sInstruction = Read-SshText $oReader
        $null = Read-SshText $oReader
        $iCount = Read-SshUInt32 $oReader
        $aPrompts = @(for ($i = 0; $i -lt $iCount; $i++) { [pscustomobject]@{ Prompt = (Read-SshText $oReader); Echo = (Read-SshBoolean $oReader) } })
        if ($null -ne $Handler) {
            $aAnswers = @(& $Handler $sName $sInstruction $aPrompts)
        } else {
            # Without handler the password answers the prompts; answering it twice in a row would only
            # repeat a failure, so a second round with prompts ends the attempt.
            if ($iRound -gt 0 -and $iCount -gt 0) {
                $oWriter = New-SshWriter 61; Write-SshUInt32 $oWriter 0
                $oResult = Send-SshAuthRequest $Session $oWriter
                continue
            }
            $sPlain = [System.Net.NetworkCredential]::new("", $Password).Password
            $aAnswers = @($aPrompts | ForEach-Object { $sPlain })
        }
        $oWriter = New-SshWriter 61
        Write-SshUInt32 $oWriter $iCount
        for ($i = 0; $i -lt $iCount; $i++) {
            $oAnswer = if ($i -lt $aAnswers.Count) { $aAnswers[$i] } else { "" }
            if ($oAnswer -is [System.Security.SecureString]) { $oAnswer = [System.Net.NetworkCredential]::new("", $oAnswer).Password }
            Write-SshString $oWriter ([string]$oAnswer)
        }
        $oResult = Send-SshAuthRequest $Session $oWriter
    }
    return $oResult
}

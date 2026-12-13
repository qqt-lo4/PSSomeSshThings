function Add-SshShellText {
    <#
    .SYNOPSIS
        Appends terminal output to the clean buffer of a shell (internal).

    .DESCRIPTION
        Removes the escape sequences (CSI, OSC, charset selection...), applies backspaces and carriage
        returns as a terminal would (a lone CR followed by text rewrites the current line), keeps tabs
        and line feeds, drops the other control characters. An escape sequence cut between two
        packets is completed with the next one.

    .PARAMETER Shell
        Shell (New-SshShell).

    .PARAMETER Text
        Decoded text.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Shell, [string]$Text)
    $sText = $Shell.EscapeCarry + $Text
    $Shell.EscapeCarry = ""
    # Keep an unfinished escape sequence for the next call
    $oTail = [regex]::Match($sText, '\x1b(\[[0-9;?<=>]*[ -/]*|\][^\x07\x1b]*(\x1b)?|[()#][0-9A-Za-z]?)?$')
    if ($oTail.Success) {
        $Shell.EscapeCarry = $oTail.Value
        $sText = $sText.Substring(0, $oTail.Index)
    }
    # Cursor moves to another line (CUP, HVP, CNL: used by Windows ConPTY instead of line feeds) become
    # a line break marker; the other escape sequences are removed
    $sText = [regex]::Replace($sText, '\x1b\[[0-9;]*[HfE]', [string][char]1)
    $sText = [regex]::Replace($sText, '\x1b\[[0-9;?<=>]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[()#][0-9A-Za-z]|\x1b[=>78DEHMNOZc]', '')
    $oBuffer = $Shell.Buffer
    foreach ($cChar in $sText.ToCharArray()) {
        $iCode = [int]$cChar
        if ($iCode -eq 1) {
            $Shell.PendingReturn = $false
            if ($oBuffer.Length -gt 0 -and $oBuffer[$oBuffer.Length - 1] -ne "`n") { $null = $oBuffer.Append("`n") }
            continue
        }
        if ($Shell.PendingReturn) {
            $Shell.PendingReturn = $false
            if ($iCode -eq 10) { $null = $oBuffer.Append("`n"); continue }
            if ($iCode -ne 13) {
                # Carriage return: the following text rewrites the current line
                $iLineStart = 0
                for ($i = $oBuffer.Length - 1; $i -ge 0; $i--) { if ($oBuffer[$i] -eq "`n") { $iLineStart = $i + 1; break } }
                $oBuffer.Length = $iLineStart
            }
        }
        switch ($iCode) {
            13 { $Shell.PendingReturn = $true }
            10 { $null = $oBuffer.Append("`n") }
            8 { if ($oBuffer.Length -gt 0 -and $oBuffer[$oBuffer.Length - 1] -ne "`n") { $oBuffer.Length-- } }
            9 { $null = $oBuffer.Append("`t") }
            default { if ($iCode -ge 32 -and $iCode -ne 127) { $null = $oBuffer.Append($cChar) } }
        }
    }
}

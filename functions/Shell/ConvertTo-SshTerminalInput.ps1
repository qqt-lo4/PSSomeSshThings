function ConvertTo-SshTerminalInput {
    <#
    .SYNOPSIS
        Converts a console key press to the bytes a terminal sends (internal).

    .DESCRIPTION
        Arrows, Home/End, Insert/Delete, Page Up/Down and F1-F12 become VT/xterm escape sequences;
        Backspace sends DEL (0x7F), Enter sends CR; Alt+key is prefixed with ESC.

    .PARAMETER Key
        Key press ([Console]::ReadKey).

    .PARAMETER Encoding
        Encoding of the characters.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([System.ConsoleKeyInfo]$Key, [System.Text.Encoding]$Encoding)
    $e = [char]27
    $hSequences = @{
        UpArrow = "$e[A"; DownArrow = "$e[B"; RightArrow = "$e[C"; LeftArrow = "$e[D"
        Home = "$e[H"; End = "$e[F"; Insert = "$e[2~"; Delete = "$e[3~"; PageUp = "$e[5~"; PageDown = "$e[6~"
        F1 = "${e}OP"; F2 = "${e}OQ"; F3 = "${e}OR"; F4 = "${e}OS"; F5 = "$e[15~"; F6 = "$e[17~"
        F7 = "$e[18~"; F8 = "$e[19~"; F9 = "$e[20~"; F10 = "$e[21~"; F11 = "$e[23~"; F12 = "$e[24~"
        Enter = "`r"; Backspace = [string][char]127; Tab = "`t"; Escape = [string]$e
    }
    $sName = $Key.Key.ToString()
    $sText = if ($hSequences.ContainsKey($sName)) { $hSequences[$sName] } elseif ($Key.KeyChar -ne [char]0) { [string]$Key.KeyChar } else { "" }
    if (($Key.Modifiers -band [System.ConsoleModifiers]::Alt) -and $sText.Length -eq 1) { $sText = "$e$sText" }
    return ,$Encoding.GetBytes($sText)
}

function Enter-SshSession {
    <#
    .SYNOPSIS
        Opens an interactive terminal on the server in the current console (Ctrl+] to leave).

    .DESCRIPTION
        Keys are sent as a terminal sends them (arrows, function keys, Ctrl+C...), the output is
        written as is: a console that understands VT sequences (Windows Terminal, PowerShell 7) shows
        colors and full-screen applications. The terminal size follows the console window.

    .PARAMETER Session
        SSH session (New-SshSession).

    .PARAMETER TerminalType
        TERM value (xterm-256color).

    .EXAMPLE
        Enter-SshSession $s

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Session,
        [string]$TerminalType = "xterm-256color"
    )
    Assert-SshSession $Session
    if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) { throw "Enter-SshSession needs an interactive console." }
    $iColumns = [Console]::WindowWidth; $iRows = [Console]::WindowHeight
    $oChannel = Open-SshChannel $Session $Session.Options.TimeoutMs
    $bTreatCtrlC = [Console]::TreatControlCAsInput
    try {
        $null = Send-SshChannelRequest $Session $oChannel "pty-req" (New-SshPtyRequestData $TerminalType $iColumns $iRows) $true $Session.Options.TimeoutMs
        if (-not (Send-SshChannelRequest $Session $oChannel "shell" $null $true $Session.Options.TimeoutMs)) { throw "The server refused to open a shell." }
        Write-Host "Connected to $($Session.ComputerName). Ctrl+] to leave." -ForegroundColor DarkGray
        [Console]::TreatControlCAsInput = $true
        $oDecoder = $Session.Encoding.GetDecoder()
        while (-not $oChannel.Closed -and $Session.Connected) {
            while ([Console]::KeyAvailable) {
                $oKey = [Console]::ReadKey($true)
                if ($oKey.Key -eq [ConsoleKey]::Oem6 -and ($oKey.Modifiers -band [ConsoleModifiers]::Control) -or $oKey.KeyChar -eq [char]29) { return }
                Send-SshChannelData $Session $oChannel (ConvertTo-ShellTerminalInput -Key $oKey -Encoding $Session.Encoding)
            }
            $null = Invoke-SshPump $Session 20 { $oChannel.Output.Length -gt 0 -or $oChannel.ErrorOutput.Length -gt 0 -or $oChannel.Closed }
            $aBytes = Join-CryptoBytes (Read-SshChannelBuffer $oChannel) (Read-SshChannelBuffer $oChannel -ErrorStream)
            if ($aBytes.Length -gt 0) {
                $aChars = New-Object char[] ($Session.Encoding.GetMaxCharCount($aBytes.Length))
                $iChars = $oDecoder.GetChars($aBytes, 0, $aBytes.Length, $aChars, 0)
                [Console]::Out.Write($aChars, 0, $iChars)
            }
            if ([Console]::WindowWidth -ne $iColumns -or [Console]::WindowHeight -ne $iRows) {
                $iColumns = [Console]::WindowWidth; $iRows = [Console]::WindowHeight
                $oSize = New-SshWriter
                Write-SshUInt32 $oSize $iColumns; Write-SshUInt32 $oSize $iRows; Write-SshUInt32 $oSize 0; Write-SshUInt32 $oSize 0
                Send-SshChannelRequest $Session $oChannel "window-change" $oSize.ToArray() $false
            }
        }
    } finally {
        [Console]::TreatControlCAsInput = $bTreatCtrlC
        Close-SshChannel $Session $oChannel 2000
        Write-Host ""
        Write-Host "Connection to $($Session.ComputerName) closed." -ForegroundColor DarkGray
    }
}

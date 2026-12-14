function Enter-SshSession {
    <#
    .SYNOPSIS
        Opens an interactive terminal on the server in the current console (Ctrl+] to leave).

    .DESCRIPTION
        Opens a shell channel with a pseudo-terminal of the size of the console window, then uses it
        with Enter-Shell (PSSomeShellThings): keys are sent as a terminal sends them (arrows, function
        keys, Ctrl+C...), the output is written as is (a console that understands VT sequences shows
        colors and full-screen applications), and the terminal size follows the console window. The
        shell channel is closed when leaving; the SSH session stays open.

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
    try {
        $null = Send-SshChannelRequest $Session $oChannel "pty-req" (New-SshPtyRequestData $TerminalType $iColumns $iRows) $true $Session.Options.TimeoutMs
        if (-not (Send-SshChannelRequest $Session $oChannel "shell" $null $true $Session.Options.TimeoutMs)) { throw "The server refused to open a shell." }
    } catch {
        Close-SshChannel $Session $oChannel 2000
        throw
    }
    $oTransport = New-SshShellTransport -Session $Session -Channel $oChannel -Columns $iColumns -Rows $iRows
    $oShell = New-ShellState -Transport $oTransport -Encoding $Session.Encoding -TypeName "PSSomeSshThings.Shell"
    Enter-Shell -Shell $oShell -Close
}

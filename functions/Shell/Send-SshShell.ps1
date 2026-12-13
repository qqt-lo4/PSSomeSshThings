function Send-SshShell {
    <#
    .SYNOPSIS
        Sends text to a shell, followed by the line ending of the shell.

    .PARAMETER Shell
        Shell (New-SshShell).

    .PARAMETER Text
        Text to send (a SecureString is accepted, for passwords).

    .PARAMETER NoNewLine
        Do not add the line ending.

    .EXAMPLE
        Send-SshShell $sh "enable"

    .EXAMPLE
        Send-SshShell $sh ([string][char]3) -NoNewLine   # Ctrl+C

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Shell,
        [Parameter(Mandatory, Position = 1)]
        [AllowEmptyString()]
        [object]$Text,
        [switch]$NoNewLine
    )
    Assert-SshSession $Shell.Session
    $sText = if ($Text -is [System.Security.SecureString]) { [System.Net.NetworkCredential]::new("", $Text).Password } else { [string]$Text }
    if (-not $NoNewLine) { $sText += $Shell.NewLine }
    Send-SshChannelData $Shell.Session $Shell.Channel ($Shell.Encoding.GetBytes($sText))
}

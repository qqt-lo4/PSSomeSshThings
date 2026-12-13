function Close-SshShell {
    <#
    .SYNOPSIS
        Closes a shell opened with New-SshShell.

    .PARAMETER Shell
        Shell.

    .EXAMPLE
        Close-SshShell $sh

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline)]
        [object]$Shell
    )
    process {
        if ($Shell.Session.Connected) {
            Send-SshChannelEof $Shell.Session $Shell.Channel
            Close-SshChannel $Shell.Session $Shell.Channel 2000
        }
    }
}

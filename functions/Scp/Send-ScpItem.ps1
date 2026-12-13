function Send-ScpItem {
    <#
    .SYNOPSIS
        Copies local files or folders to the server with SCP.

    .DESCRIPTION
        Uses the remote "scp -t" (sink mode). Folders need -Recurse. Windows has no Unix permissions:
        files are sent as 0644 and folders as 0755. Wildcards are expanded locally.

    .PARAMETER Session
        SSH session (New-SshSession).

    .PARAMETER Path
        Local files or folders (wildcards accepted).

    .PARAMETER Destination
        Remote file or folder.

    .PARAMETER Recurse
        Copy folders and their content.

    .PARAMETER PreserveTimestamp
        Keep the modification and access times.

    .PARAMETER TimeoutSec
        Maximum wait for each answer of the server.

    .EXAMPLE
        Send-ScpItem $s .\firmware.bin /tmp/

    .EXAMPLE
        Send-ScpItem $s .\site /var/www -Recurse -PreserveTimestamp

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Session,
        [Parameter(Mandatory, Position = 1)]
        [string[]]$Path,
        [Parameter(Mandatory, Position = 2)]
        [string]$Destination,
        [switch]$Recurse,
        [switch]$PreserveTimestamp,
        [ValidateRange(1, 86400)]
        [int]$TimeoutSec = 60
    )
    Assert-SshSession $Session
    $aItems = @(foreach ($sPath in $Path) { Get-Item -Path $sPath -Force -ErrorAction Stop })
    if ($aItems.Count -eq 0) { throw "No local item matches $($Path -join ', ')." }
    $iTimeout = $TimeoutSec * 1000
    $sCommand = "scp -t"
    if ($Recurse) { $sCommand += " -r" }
    if ($PreserveTimestamp) { $sCommand += " -p" }
    if ($aItems.Count -gt 1) { $sCommand += " -d" }
    $sCommand += " " + (ConvertTo-SshShellQuotedString $Destination)

    $oChannel = Open-SshChannel $Session $Session.Options.TimeoutMs
    try {
        $oData = New-SshWriter
        Write-SshString $oData $sCommand $Session.Encoding
        if (-not (Send-SshChannelRequest $Session $oChannel "exec" $oData.ToArray() $true $Session.Options.TimeoutMs)) { throw "The server refused to start scp." }
        Read-ScpAcknowledgement $Session $oChannel $iTimeout
        foreach ($oItem in $aItems) {
            if ($oItem -is [System.IO.DirectoryInfo]) {
                if (-not $Recurse) { throw "'$($oItem.FullName)' is a folder: use -Recurse." }
                Send-ScpDirectory $Session $oChannel $oItem ([bool]$PreserveTimestamp) $iTimeout
            } else {
                Send-ScpFile $Session $oChannel $oItem ([bool]$PreserveTimestamp) $iTimeout
            }
        }
        Send-SshChannelEof $Session $oChannel
        $null = Invoke-SshPump $Session $iTimeout { $oChannel.Closed -or $null -ne $oChannel.ExitStatus }
        if ($oChannel.ExitStatus -and $oChannel.ExitStatus -ne 0) {
            $sError = $Session.Encoding.GetString($oChannel.ErrorOutput.ToArray()).Trim()
            throw "scp ended with status $($oChannel.ExitStatus) on $($Session.ComputerName). $sError"
        }
    } finally {
        Close-SshChannel $Session $oChannel 2000
    }
}

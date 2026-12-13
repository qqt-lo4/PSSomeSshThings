function Receive-ScpItem {
    <#
    .SYNOPSIS
        Copies remote files or folders to the local computer with SCP.

    .DESCRIPTION
        Uses the remote "scp -f" (source mode). Remote wildcards are expanded by the remote shell.
        When Destination is an existing folder, the items are copied into it; otherwise a single file
        is written to that path.

    .PARAMETER Session
        SSH session (New-SshSession).

    .PARAMETER Path
        Remote files or folders.

    .PARAMETER Destination
        Local folder or file (current folder by default).

    .PARAMETER Recurse
        Copy folders and their content.

    .PARAMETER PreserveTimestamp
        Keep the modification and access times.

    .PARAMETER TimeoutSec
        Maximum wait for each part of the transfer.

    .OUTPUTS
        System.IO.FileInfo of the files written.

    .EXAMPLE
        Receive-ScpItem $s /var/log/syslog .\logs\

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
        [Parameter(Position = 2)]
        [string]$Destination = ".",
        [switch]$Recurse,
        [switch]$PreserveTimestamp,
        [ValidateRange(1, 86400)]
        [int]$TimeoutSec = 60
    )
    Assert-SshSession $Session
    $iTimeout = $TimeoutSec * 1000
    $sTarget = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
    $sCommand = "scp -f"
    if ($Recurse) { $sCommand += " -r" }
    if ($PreserveTimestamp) { $sCommand += " -p" }
    $sCommand += " " + (($Path | ForEach-Object { ConvertTo-SshShellQuotedString $_ }) -join " ")

    $oChannel = Open-SshChannel $Session $Session.Options.TimeoutMs
    $aFolders = New-Object System.Collections.Generic.Stack[string]
    $aFolders.Push($sTarget)
    $oTimes = $null
    $aErrors = New-Object System.Collections.Generic.List[string]
    try {
        $oData = New-SshWriter
        Write-SshString $oData $sCommand $Session.Encoding
        if (-not (Send-SshChannelRequest $Session $oChannel "exec" $oData.ToArray() $true $Session.Options.TimeoutMs)) { throw "The server refused to start scp." }
        Send-SshChannelData $Session $oChannel ([byte[]]@(0))
        while ($true) {
            if ($oChannel.Output.Length -eq 0) {
                $null = Invoke-SshPump $Session $iTimeout { $oChannel.Output.Length -gt 0 -or $oChannel.Closed -or $oChannel.Eof }
                if ($oChannel.Output.Length -eq 0) { break }
            }
            $iCode = (Read-SshChannelBytes $Session $oChannel 1 $iTimeout)[0]
            $sLine = Read-SshChannelLine $Session $oChannel $iTimeout
            switch ([char]$iCode) {
                "C" {
                    if ($sLine -notmatch '^([0-7]{4}) (\d+) (.+)$') { throw "Unexpected scp header: C$sLine" }
                    $lSize = [long]$Matches[2]; $sName = $Matches[3]
                    if ($sName -match '[\\/]' -or $sName -in ".", "..") { throw "Unsafe file name sent by the server: $sName" }
                    $sFolder = $aFolders.Peek()
                    $sFile = if ($aFolders.Count -eq 1 -and -not (Test-Path -LiteralPath $sFolder -PathType Container)) { $sFolder } else { Join-Path $sFolder $sName }
                    Send-SshChannelData $Session $oChannel ([byte[]]@(0))
                    $oStream = [System.IO.File]::Create($sFile)
                    try {
                        $lLeft = $lSize
                        # Write-Progress is slow (Windows PowerShell 5.1 above all): at most 4 updates per second
                        $oProgress = [System.Diagnostics.Stopwatch]::StartNew()
                        while ($lLeft -gt 0) {
                            if ($oChannel.Output.Length -eq 0) {
                                if (-not (Invoke-SshPump $Session $iTimeout { $oChannel.Output.Length -gt 0 -or $oChannel.Closed })) { throw "Timeout while receiving $sName." }
                            }
                            $iTake = [int][Math]::Min($lLeft, [Math]::Max(1, $oChannel.Output.Length))
                            $aChunk = Read-SshChannelBytes $Session $oChannel $iTake $iTimeout
                            $oStream.Write($aChunk, 0, $aChunk.Length)
                            $lLeft -= $aChunk.Length
                            if ($lSize -gt 1048576 -and $oProgress.ElapsedMilliseconds -ge 250) { $oProgress.Restart(); Write-Progress -Activity "scp download" -Status $sName -PercentComplete ([int](($lSize - $lLeft) * 100 / $lSize)) }
                        }
                    } finally {
                        $oStream.Dispose()
                        if ($lSize -gt 1048576) { Write-Progress -Activity "scp download" -Completed }
                    }
                    Read-ScpAcknowledgement $Session $oChannel $iTimeout
                    if ($null -ne $oTimes) {
                        [System.IO.File]::SetLastWriteTime($sFile, $oTimes.Modified)
                        [System.IO.File]::SetLastAccessTime($sFile, $oTimes.Accessed)
                        $oTimes = $null
                    }
                    Send-SshChannelData $Session $oChannel ([byte[]]@(0))
                    Get-Item -LiteralPath $sFile
                }
                "D" {
                    if ($sLine -notmatch '^([0-7]{4}) (\d+) (.+)$') { throw "Unexpected scp header: D$sLine" }
                    $sName = $Matches[3]
                    if ($sName -match '[\\/]' -or $sName -in ".", "..") { throw "Unsafe folder name sent by the server: $sName" }
                    $sFolder = Join-Path $aFolders.Peek() $sName
                    New-Item -ItemType Directory -Path $sFolder -Force | Out-Null
                    $aFolders.Push($sFolder)
                    $oTimes = $null
                    Send-SshChannelData $Session $oChannel ([byte[]]@(0))
                }
                "E" {
                    if ($aFolders.Count -gt 1) { $null = $aFolders.Pop() }
                    Send-SshChannelData $Session $oChannel ([byte[]]@(0))
                }
                "T" {
                    $aParts = $sLine -split " "
                    $oTimes = [pscustomobject]@{ Modified = (ConvertFrom-SshUnixTime ([long]$aParts[0])); Accessed = (ConvertFrom-SshUnixTime ([long]$aParts[2])) }
                    Send-SshChannelData $Session $oChannel ([byte[]]@(0))
                }
                default {
                    if ($iCode -eq 1) { $aErrors.Add($sLine); Write-Error "scp on $($Session.ComputerName): $sLine"; continue }
                    if ($iCode -eq 2) { throw "scp on $($Session.ComputerName): $sLine" }
                    throw "Unexpected scp message (code $iCode)."
                }
            }
        }
    } finally {
        Close-SshChannel $Session $oChannel 2000
    }
}

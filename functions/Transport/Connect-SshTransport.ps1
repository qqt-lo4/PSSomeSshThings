function Connect-SshTransport {
    <#
    .SYNOPSIS
        Opens the TCP connection, exchanges the protocol versions and runs the first key exchange (internal).

    .PARAMETER Session
        SSH session state (New-SshSessionState).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    $oOptions = $Session.Options
    $oTcp = New-Object System.Net.Sockets.TcpClient
    $oAsync = $oTcp.BeginConnect($Session.ComputerName, $Session.Port, $null, $null)
    if (-not $oAsync.AsyncWaitHandle.WaitOne($oOptions.ConnectTimeoutMs)) {
        $oTcp.Close()
        throw "Cannot connect to $($Session.ComputerName) on TCP port $($Session.Port) (timeout)."
    }
    try {
        $oTcp.EndConnect($oAsync)
    } catch {
        $oTcp.Close()
        $oInner = $_.Exception; while ($oInner.InnerException) { $oInner = $oInner.InnerException }
        throw "Cannot connect to $($Session.ComputerName) on TCP port $($Session.Port): $($oInner.Message)"
    }
    $oTcp.NoDelay = $true
    $oTcp.ReceiveTimeout = $oOptions.TimeoutMs
    $oTcp.SendTimeout = $oOptions.TimeoutMs
    $Session.Tcp = $oTcp
    $Session.Socket = $oTcp.Client
    $Session.Stream = $oTcp.GetStream()
    $Session.Connected = $true

    # Version exchange (RFC 4253 section 4.2): the server may send other lines before its version
    $aVersion = [System.Text.Encoding]::ASCII.GetBytes($script:SshClientVersion + "`r`n")
    $Session.Stream.Write($aVersion, 0, $aVersion.Length)
    $sServerVersion = $null
    for ($iLine = 0; $iLine -lt 50 -and -not $sServerVersion; $iLine++) {
        $oLine = New-Object System.Text.StringBuilder
        while ($true) {
            $iByte = (Read-SshStreamBytes $Session 1)[0]
            if ($iByte -eq 10) { break }
            if ($iByte -ne 13) { $null = $oLine.Append([char]$iByte) }
            if ($oLine.Length -gt 1024) { throw "Invalid SSH identification line from $($Session.ComputerName)." }
        }
        $sLine = $oLine.ToString()
        if ($sLine.StartsWith("SSH-")) { $sServerVersion = $sLine } else { Write-Verbose "Server line before version: $sLine" }
    }
    if (-not $sServerVersion) { throw "$($Session.ComputerName) did not send an SSH identification." }
    if ($sServerVersion -notmatch '^SSH-(2\.0|1\.99)-') { throw "$($Session.ComputerName) speaks an unsupported SSH version: $sServerVersion" }
    $Session.ServerVersion = $sServerVersion
    Write-Verbose "Server version: $sServerVersion"

    Invoke-SshKeyExchange -Session $Session
}

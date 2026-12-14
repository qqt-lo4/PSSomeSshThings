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

    # Version exchange (RFC 4253 section 4.2): the server may send other lines before its version.
    # The client answers once it knows the version of the server, as an SSH-1 server expects.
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
    $Session.ServerVersion = $sServerVersion
    Write-Verbose "Server version: $sServerVersion"
    if ($sServerVersion -match '^SSH-(2\.0|1\.99)-') {
        $aVersion = [System.Text.Encoding]::ASCII.GetBytes($script:SshClientVersion + "`r`n")
        $Session.Stream.Write($aVersion, 0, $aVersion.Length)
        Invoke-SshKeyExchange -Session $Session
    } elseif ($sServerVersion -match '^SSH-1\.(\d+)-') {
        if (-not $oOptions.AllowSsh1) {
            throw ("$($Session.ComputerName) speaks only SSH-1 ($sServerVersion), an obsolete and broken protocol. " +
                   "Enable SSH-2 on the equipment if possible (e.g. Cisco IOS: 'ip ssh version 2'), or use -AllowSsh1 to connect anyway.")
        }
        if ([int]$Matches[1] -lt 3) { throw "$($Session.ComputerName) speaks a too old SSH-1 version: $sServerVersion" }
        $iMinor = if ([int]$Matches[1] -ge 5) { 5 } else { 3 }
        $Session.ProtocolVersion = 1
        Write-Warning "SSH-1 connection to $($Session.ComputerName): this protocol is broken (weak key exchange, no real integrity check). Use it only on an isolated management network."
        $aVersion = [System.Text.Encoding]::ASCII.GetBytes("SSH-1.$iMinor-$($script:Ssh1ClientSoftware)`n")
        $Session.Stream.Write($aVersion, 0, $aVersion.Length)
        Invoke-Ssh1KeyExchange -Session $Session
    } else {
        throw "$($Session.ComputerName) speaks an unsupported SSH version: $sServerVersion"
    }
}

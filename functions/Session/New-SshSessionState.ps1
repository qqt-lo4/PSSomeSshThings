function New-SshSessionState {
    <#
    .SYNOPSIS
        Creates the state object of an SSH session (internal).

    .PARAMETER ComputerName
        Server.

    .PARAMETER Port
        TCP port.

    .PARAMETER Options
        Options (New-SshOptions).

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.Session).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string]$ComputerName, [int]$Port, $Options)
    $oSession = [pscustomobject]@{
        PSTypeName = "PSSomeSshThings.Session"
        ComputerName = $ComputerName
        Port = $Port
        UserName = $null
        ServerVersion = $null
        ProtocolVersion = 2
        Ssh1 = @{ ServerAuthentications = @(); SessionUsed = $false }
        HostKey = $null
        Algorithms = $null
        Connected = $false
        Authenticated = $false
        Banner = ""
        Options = $Options
        Tcp = $null; Socket = $null; Stream = $null
        ReceiveBuffer = (New-Object byte[] 524288); ReceiveStart = 0; ReceiveEnd = 0
        SessionId = $null
        SendSequence = [long]0; ReceiveSequence = [long]0
        SendCipher = $null; ReceiveCipher = $null; SendCtrNative = $null; ReceiveCtrNative = $null
        SendMac = $null; ReceiveMac = $null
        SendBlockSize = 8; ReceiveBlockSize = 8
        StrictKex = $false; KexCount = 0; InKex = $false
        BytesSinceKex = [long]0; LastKex = $null
        Extensions = @{}; ServerSignatureAlgorithms = @()
        PendingMessages = New-Object System.Collections.Queue
        Channels = @{}; NextChannelId = 0
        GlobalReplies = New-Object System.Collections.Queue
        Encoding = $Options.Encoding
        ConnectedAt = $null
    }
    $oDisplay = New-Object System.Management.Automation.PSPropertySet("DefaultDisplayPropertySet", [string[]]@("ComputerName", "Port", "UserName", "Connected", "ServerVersion", "HostKeyFingerprint"))
    $oSession | Add-Member -MemberType MemberSet -Name PSStandardMembers -Value ([System.Management.Automation.PSMemberInfo[]]@($oDisplay))
    $oSession | Add-Member -MemberType ScriptProperty -Name HostKeyFingerprint -Value { if ($this.HostKey) { $this.HostKey.Fingerprint } }
    return $oSession
}

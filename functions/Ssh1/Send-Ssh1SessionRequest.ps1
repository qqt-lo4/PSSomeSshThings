function Send-Ssh1SessionRequest {
    <#
    .SYNOPSIS
        Translates an SSH-2 channel request into its SSH-1 message (internal).

    .DESCRIPTION
        - pty-req: SSH_CMSG_REQUEST_PTY (answered by SUCCESS or FAILURE);
        - window-change: SSH_CMSG_WINDOW_SIZE;
        - exec: SSH_CMSG_EXEC_CMD, shell: SSH_CMSG_EXEC_SHELL (no answer in SSH-1: accepted);
        - subsystem: SSH-1 has none (SFTP needs SSH-2), an error is raised;
        - other requests (env, signal...) do not exist in SSH-1 and are reported as refused.

    .PARAMETER Session
        SSH session (protocol 1).

    .PARAMETER Channel
        The session channel.

    .PARAMETER Type
        SSH-2 request type.

    .PARAMETER Data
        SSH-2 request fields.

    .PARAMETER WantReply
        Return whether the request was accepted.

    .PARAMETER TimeoutMs
        Timeout when waiting for the answer.

    .OUTPUTS
        System.Boolean when WantReply; nothing otherwise.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Channel, [string]$Type, [byte[]]$Data, [bool]$WantReply, [int]$TimeoutMs = 30000)
    $bReply = $false
    switch ($Type) {
        "pty-req" {
            # SSH-2: term, columns, rows, width, height, modes; SSH-1: term, rows, columns, width, height, modes
            $oReader = New-SshReader $Data
            $sTerm = Read-SshText $oReader
            $iColumns = Read-SshUInt32 $oReader; $iRows = Read-SshUInt32 $oReader
            $iWidth = Read-SshUInt32 $oReader; $iHeight = Read-SshUInt32 $oReader
            $oWriter = New-SshWriter 10
            Write-SshString $oWriter $sTerm
            Write-SshUInt32 $oWriter $iRows; Write-SshUInt32 $oWriter $iColumns
            Write-SshUInt32 $oWriter $iWidth; Write-SshUInt32 $oWriter $iHeight
            $oWriter.WriteByte(0)
            Send-Ssh1Packet $Session $oWriter.ToArray()
            $bDone = Invoke-SshPump $Session $TimeoutMs { $Channel.RequestReplies.Count -gt 0 -or $Channel.Closed }
            if ($Channel.RequestReplies.Count -gt 0) { $bReply = [bool]$Channel.RequestReplies.Dequeue() }
            elseif (-not $bDone) { throw "Timeout waiting for the answer to the pseudo-terminal request." }
        }
        "window-change" {
            $oReader = New-SshReader $Data
            $iColumns = Read-SshUInt32 $oReader; $iRows = Read-SshUInt32 $oReader
            $iWidth = Read-SshUInt32 $oReader; $iHeight = Read-SshUInt32 $oReader
            $oWriter = New-SshWriter 11
            Write-SshUInt32 $oWriter $iRows; Write-SshUInt32 $oWriter $iColumns
            Write-SshUInt32 $oWriter $iWidth; Write-SshUInt32 $oWriter $iHeight
            Send-Ssh1Packet $Session $oWriter.ToArray()
            $bReply = $true
        }
        "exec" {
            $oWriter = New-SshWriter 13
            Write-SshString $oWriter (Read-SshBytes (New-SshReader $Data))
            Send-Ssh1Packet $Session $oWriter.ToArray()
            $bReply = $true
        }
        "shell" {
            Send-Ssh1Packet $Session ([byte[]]@(12))
            $bReply = $true
        }
        "subsystem" { throw "SSH-1 has no subsystems: SFTP needs SSH-2. Use Send-ScpItem / Receive-ScpItem to copy files." }
        default { Write-Verbose "The '$Type' request does not exist in SSH-1." }
    }
    if ($WantReply) { return $bReply }
}

function New-SshPtyRequestData {
    <#
    .SYNOPSIS
        Encodes the fields of a pty-req request (RFC 4254 section 6.2) (internal).

    .PARAMETER TerminalType
        TERM value (vt100, xterm...).

    .PARAMETER Columns
        Width in characters.

    .PARAMETER Rows
        Height in lines.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string]$TerminalType, [int]$Columns, [int]$Rows)
    $oWriter = New-SshWriter
    Write-SshString $oWriter $TerminalType
    Write-SshUInt32 $oWriter $Columns
    Write-SshUInt32 $oWriter $Rows
    Write-SshUInt32 $oWriter 0
    Write-SshUInt32 $oWriter 0
    # Terminal modes: ECHO on (53 = 1), then TTY_OP_END
    Write-SshString $oWriter ([byte[]]@(53, 0, 0, 0, 1, 0))
    return ,$oWriter.ToArray()
}

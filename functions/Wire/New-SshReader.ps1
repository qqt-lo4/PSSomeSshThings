function New-SshReader {
    <#
    .SYNOPSIS
        Creates a reader over an SSH message (internal).

    .PARAMETER Data
        The message bytes.

    .PARAMETER Offset
        Starting position (1 to skip the message number).

    .OUTPUTS
        PSCustomObject: Data, Position.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([byte[]]$Data, [int]$Offset = 0)
    return [pscustomobject]@{ Data = $Data; Position = $Offset }
}

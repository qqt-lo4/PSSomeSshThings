function ConvertTo-SshUnixTime {
    <#
    .SYNOPSIS
        Converts a UTC date to Unix time (seconds since 1970-01-01) (internal).

    .PARAMETER Date
        UTC date.

    .OUTPUTS
        System.Int64

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([datetime]$Date)
    return [long][Math]::Floor(($Date.ToUniversalTime() - [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).TotalSeconds)
}

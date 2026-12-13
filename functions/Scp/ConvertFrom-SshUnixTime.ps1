function ConvertFrom-SshUnixTime {
    <#
    .SYNOPSIS
        Converts Unix time to a local date (internal).

    .PARAMETER Seconds
        Seconds since 1970-01-01 UTC.

    .OUTPUTS
        System.DateTime (local time).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([long]$Seconds)
    return [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddSeconds($Seconds).ToLocalTime()
}

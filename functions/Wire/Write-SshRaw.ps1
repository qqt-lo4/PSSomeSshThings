function Write-SshRaw {
    <#
    .SYNOPSIS
        Appends bytes without length prefix to an SSH message (internal).

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Bytes
        The bytes.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [byte[]]$Bytes)
    if ($null -ne $Bytes -and $Bytes.Length -gt 0) { $Writer.Write($Bytes, 0, $Bytes.Length) }
}

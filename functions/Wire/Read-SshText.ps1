function Read-SshText {
    <#
    .SYNOPSIS
        Reads an SSH string as text (internal).

    .PARAMETER Reader
        Reader (New-SshReader).

    .PARAMETER Encoding
        Text encoding (UTF-8 by default).

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader, [System.Text.Encoding]$Encoding)
    if ($null -eq $Encoding) { $Encoding = [System.Text.Encoding]::UTF8 }
    return $Encoding.GetString((Read-SshBytes $Reader))
}

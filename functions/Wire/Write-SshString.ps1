function Write-SshString {
    <#
    .SYNOPSIS
        Appends an SSH string (32-bit length + bytes) to an SSH message (internal).

    .DESCRIPTION
        A byte array is written as is; any other value is converted to text and encoded in UTF-8
        (or the given encoding).

    .PARAMETER Writer
        Buffer (New-SshWriter).

    .PARAMETER Value
        Byte array or text.

    .PARAMETER Encoding
        Text encoding (UTF-8 by default).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, $Value, [System.Text.Encoding]$Encoding)
    if ($null -eq $Value) { $aBytes = New-Object byte[] 0 }
    elseif ($Value -is [byte[]]) { $aBytes = $Value }
    else {
        if ($null -eq $Encoding) { $Encoding = [System.Text.Encoding]::UTF8 }
        $aBytes = $Encoding.GetBytes([string]$Value)
    }
    Write-SshUInt32 $Writer $aBytes.Length
    if ($aBytes.Length -gt 0) { $Writer.Write($aBytes, 0, $aBytes.Length) }
}

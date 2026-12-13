function ConvertTo-SshShellQuotedString {
    <#
    .SYNOPSIS
        Quotes a path for a POSIX shell (single quotes) (internal).

    .DESCRIPTION
        A path made only of safe characters (letters, digits, _ . / : ~ + - @ %) or containing wildcards
        (* ? [) is left as is: no quoting is needed, it also works with cmd.exe (Windows OpenSSH), and the
        remote shell expands the wildcards.

    .PARAMETER Text
        Path.

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string]$Text)
    if ($Text -match '^[A-Za-z0-9_./:~+@%-]+$' -or $Text -match '[\*\?\[]') { return $Text }
    return "'" + $Text.Replace("'", "'\''") + "'"
}

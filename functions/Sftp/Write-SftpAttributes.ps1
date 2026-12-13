function Write-SftpAttributes {
    <#
    .SYNOPSIS
        Writes SFTP v3 file attributes (internal).

    .PARAMETER Writer
        Buffer.

    .PARAMETER Attributes
        Hashtable: Size, Permissions, AccessTime / ModifyTime (optional).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Writer, [hashtable]$Attributes)
    $iFlags = 0
    if ($null -ne $Attributes) {
        if ($Attributes.ContainsKey("Size")) { $iFlags = $iFlags -bor 0x1 }
        if ($Attributes.ContainsKey("Permissions")) { $iFlags = $iFlags -bor 0x4 }
        if ($Attributes.ContainsKey("ModifyTime")) { $iFlags = $iFlags -bor 0x8 }
    }
    Write-SshUInt32 $Writer $iFlags
    if ($iFlags -band 0x1) { Write-SshUInt64 $Writer $Attributes.Size }
    if ($iFlags -band 0x4) { Write-SshUInt32 $Writer $Attributes.Permissions }
    if ($iFlags -band 0x8) {
        $lAccess = if ($Attributes.ContainsKey("AccessTime")) { $Attributes.AccessTime } else { $Attributes.ModifyTime }
        Write-SshUInt32 $Writer $lAccess
        Write-SshUInt32 $Writer $Attributes.ModifyTime
    }
}

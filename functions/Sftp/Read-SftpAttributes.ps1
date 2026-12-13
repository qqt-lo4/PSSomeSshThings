function Read-SftpAttributes {
    <#
    .SYNOPSIS
        Reads SFTP v3 file attributes (internal).

    .PARAMETER Reader
        Reader positioned on the attributes.

    .OUTPUTS
        Hashtable: Size, Uid, Gid, Permissions, AccessTime, ModifyTime (when present).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Reader)
    $iFlags = Read-SshUInt32 $Reader
    $hAttributes = @{}
    if ($iFlags -band 0x1) { $hAttributes.Size = Read-SshUInt64 $Reader }
    if ($iFlags -band 0x2) { $hAttributes.Uid = Read-SshUInt32 $Reader; $hAttributes.Gid = Read-SshUInt32 $Reader }
    if ($iFlags -band 0x4) { $hAttributes.Permissions = Read-SshUInt32 $Reader }
    if ($iFlags -band 0x8) { $hAttributes.AccessTime = Read-SshUInt32 $Reader; $hAttributes.ModifyTime = Read-SshUInt32 $Reader }
    if ($iFlags -band 0x80000000) {
        $iCount = Read-SshUInt32 $Reader
        for ($i = 0; $i -lt $iCount; $i++) { $null = Read-SshBytes $Reader; $null = Read-SshBytes $Reader }
    }
    return $hAttributes
}

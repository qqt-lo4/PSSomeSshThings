function ConvertTo-SftpItem {
    <#
    .SYNOPSIS
        Builds the object describing a remote file or folder (internal).

    .PARAMETER FullName
        Full remote path.

    .PARAMETER Attributes
        Attributes (Read-SftpAttributes).

    .PARAMETER LongName
        "ls -l" line sent by the server, when known.

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.SftpItem).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string]$FullName, [hashtable]$Attributes, [string]$LongName)
    $iPermissions = if ($Attributes.ContainsKey("Permissions")) { [long]$Attributes.Permissions } else { 0 }
    $iType = $iPermissions -band 0xF000
    $sMode = ""
    if ($Attributes.ContainsKey("Permissions")) {
        $sTypeChar = switch ($iType) { 0x4000 { "d" } 0xA000 { "l" } 0x8000 { "-" } 0x2000 { "c" } 0x6000 { "b" } 0x1000 { "p" } 0xC000 { "s" } default { "?" } }
        $sRights = -join (8, 7, 6, 5, 4, 3, 2, 1, 0 | ForEach-Object { if ($iPermissions -band (1 -shl $_)) { "rwx"[(8 - $_) % 3] } else { "-" } })
        $sMode = $sTypeChar + $sRights
    }
    $iLeaf = $FullName.TrimEnd("/").LastIndexOf("/")
    $sName = if ($iLeaf -ge 0) { $FullName.TrimEnd("/").Substring($iLeaf + 1) } else { $FullName }
    if (-not $sName) { $sName = "/" }
    return [pscustomobject]@{
        PSTypeName     = "PSSomeSshThings.SftpItem"
        Name           = $sName
        FullName       = $FullName
        IsDirectory    = ($iType -eq 0x4000)
        IsLink         = ($iType -eq 0xA000)
        Length         = if ($Attributes.ContainsKey("Size")) { [long]$Attributes.Size } else { $null }
        Mode           = $sMode
        Permissions    = if ($Attributes.ContainsKey("Permissions")) { [Convert]::ToString($iPermissions -band 0xFFF, 8).PadLeft(4, "0") } else { $null }
        LastWriteTime  = if ($Attributes.ContainsKey("ModifyTime")) { ConvertFrom-SshUnixTime $Attributes.ModifyTime } else { $null }
        LastAccessTime = if ($Attributes.ContainsKey("AccessTime")) { ConvertFrom-SshUnixTime $Attributes.AccessTime } else { $null }
        Uid            = $Attributes.Uid
        Gid            = $Attributes.Gid
        LongName       = $LongName
    }
}

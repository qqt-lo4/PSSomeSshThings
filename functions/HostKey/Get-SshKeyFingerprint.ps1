function Get-SshKeyFingerprint {
    <#
    .SYNOPSIS
        Returns the fingerprint of an SSH public key, as ssh-keygen -l shows it.

    .PARAMETER Blob
        Public key blob.

    .PARAMETER MD5
        Old MD5 format ("MD5:aa:bb:..."), shown by old equipment.

    .OUTPUTS
        System.String ("SHA256:..." or "MD5:...").

    .EXAMPLE
        Get-SshKeyFingerprint $oKey.Blob

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param(
        [Parameter(Mandatory, Position = 0)]
        [byte[]]$Blob,
        [switch]$MD5
    )
    if ($MD5) { return "MD5:" + (ConvertTo-CryptoHex (Get-CryptoHash MD5 $Blob) -Separator ":") }
    return "SHA256:" + [Convert]::ToBase64String((Get-CryptoHash SHA256 $Blob)).TrimEnd("=")
}

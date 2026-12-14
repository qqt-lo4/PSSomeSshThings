function New-SshOptions {
    <#
    .SYNOPSIS
        Builds and checks the connection options of a session (internal).

    .DESCRIPTION
        Without explicit lists, the modern algorithms are offered; -AllowLegacyAlgorithms adds the old
        ones (SHA-1 key exchanges, ssh-rsa, CBC ciphers, HMAC-SHA1) after them. Explicit lists replace
        the defaults and are checked against what the module implements. AllowSsh1 accepts servers
        that speak only the obsolete SSH-1 protocol.

    .OUTPUTS
        PSCustomObject

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param(
        [bool]$AllowLegacyAlgorithms,
        [string[]]$KexAlgorithms,
        [string[]]$Ciphers,
        [string[]]$MacAlgorithms,
        [string[]]$HostKeyAlgorithms,
        [string]$HostKeyPolicy = "AcceptNew",
        [string[]]$HostKeyFingerprint,
        [string]$KnownHostsPath,
        [int]$ConnectTimeoutSec = 15,
        [int]$TimeoutSec = 30,
        [System.Text.Encoding]$Encoding,
        [bool]$AllowSsh1
    )
    $hTables = @(
        @{ Name = "KexAlgorithms"; Table = $script:SshKexAlgorithms; Given = $KexAlgorithms; Kind = "key exchange" }
        @{ Name = "Ciphers"; Table = $script:SshCiphers; Given = $Ciphers; Kind = "cipher" }
        @{ Name = "Macs"; Table = $script:SshMacs; Given = $MacAlgorithms; Kind = "MAC" }
        @{ Name = "HostKeyAlgorithms"; Table = $script:SshHostKeyAlgorithms; Given = $HostKeyAlgorithms; Kind = "host key" }
    )
    $hResult = [ordered]@{}
    foreach ($hTable in $hTables) {
        if ($hTable.Given) {
            foreach ($sName in $hTable.Given) {
                if (-not $hTable.Table.Contains($sName)) { throw "Unsupported $($hTable.Kind) algorithm: $sName. Supported: $(@($hTable.Table.Keys) -join ', ')." }
            }
            $hResult[$hTable.Name] = [string[]]$hTable.Given
        } else {
            $aModern = @($hTable.Table.Keys | Where-Object { -not $hTable.Table[$_].Legacy })
            $aLegacy = @($hTable.Table.Keys | Where-Object { $hTable.Table[$_].Legacy })
            $hResult[$hTable.Name] = if ($AllowLegacyAlgorithms) { [string[]]($aModern + $aLegacy) } else { [string[]]$aModern }
        }
    }
    if ($null -eq $Encoding) { $Encoding = New-Object System.Text.UTF8Encoding $false }
    $hResult.AllowLegacyAlgorithms = $AllowLegacyAlgorithms
    $hResult.AllowSsh1 = $AllowSsh1
    $hResult.GexMinimumBits = if ($AllowLegacyAlgorithms) { 1024 } else { 2048 }
    $hResult.HostKeyPolicy = $HostKeyPolicy
    $hResult.HostKeyReadOnly = $false
    $hResult.HostKeyFingerprint = $HostKeyFingerprint
    $hResult.KnownHostsPath = $KnownHostsPath
    $hResult.ConnectTimeoutMs = $ConnectTimeoutSec * 1000
    $hResult.TimeoutMs = $TimeoutSec * 1000
    $hResult.Encoding = $Encoding
    return [pscustomobject]$hResult
}

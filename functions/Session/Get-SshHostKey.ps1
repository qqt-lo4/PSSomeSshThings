function Get-SshHostKey {
    <#
    .SYNOPSIS
        Reads the host key of an SSH server without authenticating, to check or pin it.

    .DESCRIPTION
        Runs the key exchange only. The key signature is checked, but known_hosts is neither read
        nor written. Compare the fingerprint with the one shown by the equipment, then use
        -HostKeyFingerprint or let New-SshSession record it.

    .PARAMETER ComputerName
        Server name or address.

    .PARAMETER Port
        TCP port.

    .PARAMETER HostKeyAlgorithms
        Host key algorithms to ask for (to read a key of a given type).

    .PARAMETER AllowLegacyAlgorithms
        Also offer the old algorithms.

    .PARAMETER TimeoutSec
        Timeout.

    .PARAMETER AllowSsh1
        Also read the key of a server that speaks only SSH-1 (shown as an ssh-rsa key).

    .OUTPUTS
        PSCustomObject: ComputerName, Port, KeyType, Bits, Fingerprint, FingerprintMD5,
        FingerprintSsh1 (SSH-1 server: MD5 fingerprint as PuTTY shows it; $null in SSH-2), PublicKey,
        ServerVersion, Algorithms.

    .EXAMPLE
        Get-SshHostKey 192.0.2.10 | Format-List

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory, Position = 0)]
        [string]$ComputerName,
        [ValidateRange(1, 65535)]
        [int]$Port = 22,
        [string[]]$HostKeyAlgorithms,
        [switch]$AllowLegacyAlgorithms,
        [ValidateRange(1, 3600)]
        [int]$TimeoutSec = 15,
        [switch]$AllowSsh1
    )
    $oOptions = New-SshOptions -AllowLegacyAlgorithms ([bool]$AllowLegacyAlgorithms) -HostKeyAlgorithms $HostKeyAlgorithms -HostKeyPolicy "None" -ConnectTimeoutSec $TimeoutSec -TimeoutSec $TimeoutSec -AllowSsh1 ([bool]$AllowSsh1)
    $oSession = New-SshSessionState -ComputerName $ComputerName -Port $Port -Options $oOptions
    $oSession.Options.HostKeyReadOnly = $true
    try {
        try {
            Connect-SshTransport $oSession
        } catch {
            if ($null -eq $oSession.HostKey) { throw }
        }
        $oKey = $oSession.HostKey
        return [pscustomobject]@{
            ComputerName   = $ComputerName
            Port           = $Port
            KeyType        = $oKey.KeyType
            Bits           = $oKey.Bits
            Fingerprint    = $oKey.Fingerprint
            FingerprintMD5 = $oKey.FingerprintMD5
            FingerprintSsh1 = if ($oKey.PSObject.Properties["FingerprintSsh1"]) { $oKey.FingerprintSsh1 } else { $null }
            PublicKey      = "$($oKey.KeyType) $([Convert]::ToBase64String($oKey.Blob))"
            ServerVersion  = $oSession.ServerVersion
            Algorithms     = $oSession.Algorithms
        }
    } finally {
        Remove-SshSession $oSession
    }
}

function New-SshSession {
    <#
    .SYNOPSIS
        Opens an authenticated SSH-2 session to a server or network equipment.

    .DESCRIPTION
        Connects, negotiates the algorithms, checks the host key (known_hosts or pinned fingerprint)
        and authenticates with a key, a password and/or keyboard-interactive.

        Algorithms offered by default: curve25519-sha256, ecdh-sha2-nistp256/384/521,
        diffie-hellman-group-exchange-sha256, group16-sha512, group14-sha256; host keys ssh-ed25519,
        ecdsa-sha2-*, rsa-sha2-512/256; aes256/192/128-ctr; hmac-sha2-256/512 (and -etm).
        -AllowLegacyAlgorithms adds, after them, what old equipment still uses: diffie-hellman-group14-
        sha1, group-exchange-sha1, group1-sha1, ssh-rsa, aes-cbc, 3des-cbc, hmac-sha1.
        Strict key exchange (Terrapin, CVE-2023-48795) is used when the server supports it.

        A server that speaks only SSH-1 (version SSH-1.5 or SSH-1.3) is refused unless -AllowSsh1 is
        given. SSH-1 is broken: use it only for equipment that cannot be upgraded, on an isolated
        management network. An SSH-1 session supports password authentication only, 3des encryption,
        and runs a single command or shell (or one SCP transfer): open a new session for the next
        one. SFTP does not exist in SSH-1. A server that offers both versions (SSH-1.99) is always
        used in SSH-2.

        Host key policy: AcceptNew (default) records an unknown key in known_hosts and refuses a key
        that changed; Strict refuses an unknown key; None checks nothing. -HostKeyFingerprint pins
        the accepted fingerprints ("SHA256:..." or "MD5:aa:bb:..."), known_hosts is then not used.

    .PARAMETER ComputerName
        Server name or address.

    .PARAMETER Port
        TCP port (22).

    .PARAMETER Credential
        User name and password.

    .PARAMETER UserName
        User name (when no credential is given, or to override it).

    .PARAMETER KeyFile
        Private key file (OpenSSH, PEM / PKCS#8 or PuTTY PPK).

    .PARAMETER KeyPassphrase
        Passphrase of the key file.

    .PARAMETER Key
        Key already imported with Import-SshKey (avoids decrypting it at each connection).

    .PARAMETER HostKeyPolicy
        AcceptNew, Strict or None.

    .PARAMETER HostKeyFingerprint
        Accepted host key fingerprints.

    .PARAMETER KnownHostsPath
        known_hosts file ($HOME\.ssh\known_hosts).

    .PARAMETER ConnectTimeoutSec
        TCP connection timeout.

    .PARAMETER TimeoutSec
        Timeout of the protocol steps.

    .PARAMETER AllowLegacyAlgorithms
        Also offer the old algorithms.

    .PARAMETER KexAlgorithms
        Key exchange algorithms to offer, in order (replaces the defaults).

    .PARAMETER Ciphers
        Ciphers to offer, in order.

    .PARAMETER MacAlgorithms
        MAC algorithms to offer, in order.

    .PARAMETER HostKeyAlgorithms
        Host key algorithms to accept, in order.

    .PARAMETER KeyboardInteractiveHandler
        Scriptblock answering keyboard-interactive prompts (one-time password...): receives Name,
        Instruction and the prompts (Prompt, Echo), returns one answer per prompt.

    .PARAMETER Encoding
        Text encoding of commands and output (UTF-8).

    .PARAMETER AllowSsh1
        Accept a server that speaks only the obsolete SSH-1 protocol (password authentication only).

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.Session).

    .EXAMPLE
        $s = New-SshSession -ComputerName sw-core-01 -Credential (Get-Credential) -AllowLegacyAlgorithms

    .EXAMPLE
        $s = New-SshSession srv01 -UserName deploy -KeyFile "$HOME\.ssh\id_ed25519" -HostKeyPolicy Strict

    .EXAMPLE
        $s = New-SshSession old-switch -Credential $cred -AllowSsh1
        $sh = New-SshShell $s -Prompt '[\w\-\.\(\)]+[>#]\s*$'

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
        [System.Management.Automation.PSCredential]$Credential,
        [string]$UserName,
        [string]$KeyFile,
        [System.Security.SecureString]$KeyPassphrase,
        [object]$Key,
        [ValidateSet("AcceptNew", "Strict", "None")]
        [string]$HostKeyPolicy = "AcceptNew",
        [string[]]$HostKeyFingerprint,
        [string]$KnownHostsPath = (Join-Path $HOME (Join-Path ".ssh" "known_hosts")),
        [ValidateRange(1, 3600)]
        [int]$ConnectTimeoutSec = 15,
        [ValidateRange(1, 86400)]
        [int]$TimeoutSec = 30,
        [switch]$AllowLegacyAlgorithms,
        [string[]]$KexAlgorithms,
        [string[]]$Ciphers,
        [string[]]$MacAlgorithms,
        [string[]]$HostKeyAlgorithms,
        [scriptblock]$KeyboardInteractiveHandler,
        [System.Text.Encoding]$Encoding,
        [switch]$AllowSsh1
    )
    $sUser = if ($UserName) { $UserName } elseif ($Credential) { $Credential.UserName } else { $null }
    if (-not $sUser) { throw "A user name is needed: -UserName or -Credential." }
    $oKey = $Key
    if ($KeyFile) { $oKey = Import-SshKey -Path $KeyFile -Passphrase $KeyPassphrase }
    if ($null -ne $oKey -and $oKey.PSObject.TypeNames -notcontains "PSSomeSshThings.Key") { throw "-Key expects an object made by Import-SshKey." }
    $ssPassword = if ($Credential) { $Credential.Password } else { $null }
    if ($null -eq $oKey -and $null -eq $ssPassword -and $null -eq $KeyboardInteractiveHandler) {
        throw "No credential: give -Credential, -KeyFile / -Key, or -KeyboardInteractiveHandler."
    }

    $hOptions = @{
        AllowLegacyAlgorithms = [bool]$AllowLegacyAlgorithms; KexAlgorithms = $KexAlgorithms; Ciphers = $Ciphers
        MacAlgorithms = $MacAlgorithms; HostKeyAlgorithms = $HostKeyAlgorithms; HostKeyPolicy = $HostKeyPolicy
        HostKeyFingerprint = $HostKeyFingerprint; KnownHostsPath = $KnownHostsPath
        ConnectTimeoutSec = $ConnectTimeoutSec; TimeoutSec = $TimeoutSec; Encoding = $Encoding; AllowSsh1 = [bool]$AllowSsh1
    }
    $oSession = New-SshSessionState -ComputerName $ComputerName -Port $Port -Options (New-SshOptions @hOptions)
    $oSession.UserName = $sUser
    try {
        Connect-SshTransport $oSession
        if ($oSession.ProtocolVersion -eq 1) {
            Invoke-Ssh1Authentication -Session $oSession -UserName $sUser -Password $ssPassword
        } else {
            Invoke-SshUserAuthentication -Session $oSession -UserName $sUser -Password $ssPassword -Key $oKey -KeyboardInteractiveHandler $KeyboardInteractiveHandler
        }
    } catch {
        Close-SshTransport $oSession
        throw
    }
    $oSession.ConnectedAt = Get-Date
    Write-Verbose "Connected to $ComputerName as $sUser ($($oSession.Algorithms.Kex), $($oSession.Algorithms.CipherClientToServer))."
    return $oSession
}

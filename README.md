# PSSomeSshThings

SSH-2 client written in PowerShell (and SSH-1 for old equipment, with `-AllowSsh1`), without any third-party DLL or external `ssh.exe`: run commands, drive interactive shells of network equipment (expect-like), open a terminal in the console, copy files with SCP and SFTP, authenticate with keys, passwords or keyboard-interactive prompts, and check host keys against `known_hosts`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- [PSSomeCryptoThings](../PSSomeCryptoThings) (cryptography) and [PSSomeShellThings](../PSSomeShellThings) (interactive shells): imported automatically from the sibling folders, or from `PSModulePath`

## Installation

Import the module from the `UDF` directory (PSSomeCryptoThings and PSSomeShellThings are loaded with it):

```powershell
Import-Module "S:\Scripts\PowerShell\UDF\PSSomeSshThings"
```

## Examples

```powershell
# Connect with a password (the host key is added to ~/.ssh/known_hosts on first connection)
$s = New-SshSession -ComputerName srv01 -Credential (Get-Credential)

# ... or with a private key (OpenSSH, PEM, PKCS#8 or PuTTY PPK, encrypted or not)
$s = New-SshSession srv01 -UserName deploy -KeyFile "$HOME\.ssh\id_ed25519" -HostKeyPolicy Strict

# Commands: output, error output and exit status
Invoke-SshCommand $s "uname -a; id"
"df -h", "uptime" | Invoke-SshCommand $s | Format-Table Command, ExitStatus, Output
Invoke-SshCommand $s "sort | uniq -c" -StandardInput "b", "a", "b" -OutputOnly

# Network equipment: interactive shell with prompt detection
$sw = New-SshSession sw-core-01 -Credential $cred -AllowLegacyAlgorithms
$sh = New-SshShell $sw -Prompt '[\w\-\.\(\)]+[>#]\s*$'
Invoke-ShellCommand $sh "show version"
Send-ShellText $sh "copy running-config startup-config"
$r = Wait-ShellPattern $sh ([ordered]@{ Confirm = '\[confirm\]|\?\s*$'; Prompt = '#\s*$' }) -Response @{ Confirm = "" }
Close-Shell $sh

# Interactive terminal in the console (Ctrl+] to leave)
Enter-SshSession $s

# SCP
Send-ScpItem $s .\firmware.bin /tmp/
Receive-ScpItem $s /var/log/syslog .\logs\

# SFTP
$sf = New-SftpSession $s
Get-SftpChildItem $sf /var/log -Filter *.gz | Receive-SftpItem $sf -Destination .\archives
Send-SftpItem $sf .\site /var/www/site -Recurse -Force
Set-SftpContent $sf /etc/motd "Maintenance on Sunday"
Close-SftpSession $sf

Remove-SshSession $s
```

## Host key checking

| `-HostKeyPolicy` | Unknown host | Known host, same key | Known host, other key |
|---|---|---|---|
| `AcceptNew` (default) | Key added to known_hosts, warning | Connects | Refused |
| `Strict` | Refused | Connects | Refused |
| `None` | Not checked (warning) | Not checked | Not checked |

- The default file is `~/.ssh/known_hosts` (`-KnownHostsPath` to change it). Hashed entries (`|1|...`), `[host]:port`, wildcards, negations and `@revoked` are understood, so the file can be shared with OpenSSH.
- `-HostKeyFingerprint` pins one or several fingerprints (`SHA256:...` or MD5) and bypasses the file. `Get-SshHostKey` reads the key of a server without logging in, to pin it.

## Algorithms

| Kind | Enabled by default | With `-AllowLegacyAlgorithms` |
|---|---|---|
| Key exchange | curve25519-sha256 (and @libssh.org), ecdh-sha2-nistp256/384/521, diffie-hellman-group-exchange-sha256, diffie-hellman-group16-sha512, diffie-hellman-group14-sha256 | diffie-hellman-group14-sha1, diffie-hellman-group-exchange-sha1, diffie-hellman-group1-sha1 |
| Host key | ssh-ed25519, ecdsa-sha2-nistp256/384/521, rsa-sha2-512, rsa-sha2-256 | ssh-rsa (SHA-1) |
| Cipher | aes256-ctr, aes192-ctr, aes128-ctr | aes256-cbc, aes192-cbc, aes128-cbc, 3des-cbc |
| MAC | hmac-sha2-256-etm, hmac-sha2-512-etm, hmac-sha2-256, hmac-sha2-512 | hmac-sha1-etm, hmac-sha1 |

- Strict key exchange (`kex-strict-c-v00@openssh.com`, Terrapin protection) and `server-sig-algs` (RFC 8308) are supported.
- Legacy algorithms stay off unless asked for; when a server only offers them, the error message says so.
- Not supported: chacha20-poly1305, AES-GCM, post-quantum key exchanges (mlkem768x25519, sntrup761), SSH certificates, agent and port forwarding.

## SSH-1 (old equipment)

Some old switches speak only SSH-1 (version `SSH-1.5` or `SSH-1.3`). The protocol is broken (weak key exchange, CRC-32 instead of a MAC, no re-keying), so these servers are refused unless `-AllowSsh1` is given, and a warning is shown at each connection. Enable SSH-2 on the equipment whenever possible (e.g. Cisco IOS: `crypto key generate rsa modulus 2048` then `ip ssh version 2`). A server that offers both versions (`SSH-1.99`) is always used in SSH-2.

```powershell
$s = New-SshSession old-switch -Credential $cred -AllowSsh1
$sh = New-SshShell $s -Prompt '[\w\-\.\(\)]+[>#]\s*$'
Invoke-ShellCommand $sh "show running-config"
Remove-SshSession $s
```

| | SSH-1 support |
|---|---|
| Cipher | 3des (the SSH-1 variant: three DES-CBC passes) |
| Authentication | Password only |
| Host key | Checked like an SSH-2 `ssh-rsa` key (same known_hosts entry and `SHA256:` / `MD5:` fingerprints as the RSA key of the equipment in SSH-2); `Get-SshHostKey -AllowSsh1` reads it |
| Session | One command, shell or SCP transfer per connection (an SSH-1 rule): open a new session for the next one |
| Not available | SFTP (SSH-2 only), key and keyboard-interactive authentication, Blowfish / DES / IDEA ciphers, compression, forwarding |

PuTTY shows another MD5 fingerprint for SSH-1 keys, computed on the raw modulus and exponent (e.g. `1024 bb:ef:c1:...`). `Get-SshHostKey -AllowSsh1` returns it in `FingerprintSsh1` (`$null` for an SSH-2 server), the connection messages show it, and `-HostKeyFingerprint` accepts it as PuTTY writes it (`1024 bb:ef:...`, `bb:ef:...` or `MD5:bb:ef:...`):

```powershell
Get-SshHostKey old-switch -AllowSsh1 | Select-Object Fingerprint, FingerprintSsh1
$s = New-SshSession old-switch -Credential $cred -AllowSsh1 -HostKeyFingerprint "1024 bb:ef:c1:2b:a6:c3:16:fa:e6:b7:d7:01:61:bc:a6:28"
```

## User keys

| Format | Key types | Encryption |
|---|---|---|
| OpenSSH (`openssh-key-v1`) | ed25519, ecdsa 256/384/521, rsa | bcrypt_pbkdf + AES-CTR/CBC |
| PEM PKCS#1 / SEC 1 | rsa, ecdsa | Legacy OpenSSL (`Proc-Type`, AES/3DES-CBC) |
| PKCS#8 | rsa, ecdsa, ed25519 | PBES2 (PBKDF2 + AES/3DES-CBC) |
| PuTTY PPK v2 / v3 | ed25519, ecdsa, rsa | AES-256-CBC (SHA-1 for v2, Argon2 for v3) |

RSA keys sign with rsa-sha2-512 / rsa-sha2-256 when the server accepts them, ssh-rsa otherwise (legacy servers).

## Performance

Measured on localhost (Windows OpenSSH server), 3 MB file:

| | Windows PowerShell 5.1 | PowerShell 7 |
|---|---|---|
| SFTP upload / download | 0.4-0.7 s / 0.3-0.5 s | 0.1-0.4 s / 0.1-0.4 s |
| SCP upload / download | 0.35 s / 0.35 s | 0.3-0.4 s / 0.35-0.5 s |
| Connection (curve25519, ed25519 key) | about 0.7 s | about 0.4 s |

The packet path uses .NET calls directly (no helper function per packet); AES-CTR uses the native helper of PSSomeCryptoThings.

## Functions

### Session (3 public)

| Function | Description |
|---|---|
| `New-SshSession` | Opens an authenticated SSH-2 session (or SSH-1 with `-AllowSsh1`) to a server or network equipment |
| `Remove-SshSession` | Closes an SSH session |
| `Get-SshHostKey` | Reads the host key of an SSH server without authenticating, to check or pin it |

### Exec (1)

| Function | Description |
|---|---|
| `Invoke-SshCommand` | Runs commands on the server ("exec" channel) and returns their output and exit status |

### Shell (2 public)

| Function | Description |
|---|---|
| `New-SshShell` | Opens an interactive shell with a pseudo-terminal, the way network equipment expects it |
| `Enter-SshSession` | Opens an interactive terminal on the server in the current console (Ctrl+] to leave), through `Enter-Shell` |

The shell returned by `New-SshShell` is driven with the cmdlets of [PSSomeShellThings](../PSSomeShellThings), the same ones as a Telnet session of [PSSomeTelnetThings](../PSSomeTelnetThings): `Invoke-ShellCommand`, `Send-ShellText`, `Read-ShellText`, `Wait-ShellPattern`, `Close-Shell`, and `Enter-Shell` to take the hand interactively in the middle of a script (Ctrl+] gives it back, the shell stays open). Pagers (`--More--`, `Press any key to continue`...) are answered automatically, and the escape sequences of the terminal are removed from the output (including the cursor moves of Windows ConPTY).

The former names `Invoke-SshShellCommand`, `Send-SshShell`, `Read-SshShell`, `Wait-SshShell` and `Close-SshShell` remain as aliases.

### Scp (2 public)

| Function | Description |
|---|---|
| `Send-ScpItem` | Copies local files or folders to the server |
| `Receive-ScpItem` | Copies remote files or folders to the local computer |

### Sftp (15 public)

| Function | Description |
|---|---|
| `New-SftpSession` | Opens an SFTP (version 3) session over an SSH session |
| `Close-SftpSession` | Closes an SFTP session (the SSH session stays open) |
| `Get-SftpLocation` | Returns the current remote folder |
| `Set-SftpLocation` | Changes the current remote folder (relative paths are resolved from it) |
| `Get-SftpChildItem` | Lists a remote folder (wildcards, -Filter, -Recurse, -File, -Directory) |
| `Get-SftpItem` | Returns the description of a remote file or folder |
| `Test-SftpPath` | Tells whether a remote path exists |
| `New-SftpDirectory` | Creates a remote folder; with -Force, also the missing parent folders |
| `Remove-SftpItem` | Deletes remote files or folders (wildcards; -Recurse for non-empty folders) |
| `Rename-SftpItem` | Renames or moves a remote item; -Force replaces an existing destination |
| `Set-SftpPermission` | Changes the permissions (chmod) of a remote item |
| `Send-SftpItem` | Uploads local files or folders |
| `Receive-SftpItem` | Downloads remote files or folders (pipeline from `Get-SftpChildItem`) |
| `Get-SftpContent` | Reads the content of a remote file, as text or bytes |
| `Set-SftpContent` | Writes text or bytes to a remote file (-Append to add at the end) |

Transfers keep several requests in flight (`New-SftpSession -MaxRequests`, 16 by default).

### Keys and host keys (7 public)

| Function | Description |
|---|---|
| `Import-SshKey` | Reads an SSH private key file, to authenticate with `New-SshSession -Key` |
| `New-SshUserSignature` | Signs data with an SSH private key and returns the SSH signature blob |
| `Test-SshSignature` | Verifies an SSH signature blob made with a public key |
| `ConvertFrom-SshPublicKeyBlob` | Decodes an SSH public key blob |
| `Get-SshKeyFingerprint` | Returns the fingerprint of an SSH public key, as `ssh-keygen -l` shows it |
| `Get-SshKnownHostEntry` | Returns the known_hosts entries that apply to a host |
| `Add-SshKnownHostEntry` | Adds a host key to a known_hosts file |

### Internal functions

The protocol layers are split into small internal functions (exported, but not meant to be called directly):

| Folder | Content |
|---|---|
| `Transport` (10) | TCP connection, version exchange, binary packets (encryption, MAC), receive buffer |
| `Kex` (15) | Algorithm negotiation, curve25519 / ECDH / DH / DH-GEX exchanges, key derivation |
| `Auth` (7) | Public key, password and keyboard-interactive authentication (RFC 4252, RFC 4256) |
| `Channel` (13) | Connection layer (RFC 4254): channels, windows, requests, message dispatch |
| `Wire` (19) | Reading and writing of SSH data types (uint32, string, mpint, name-list...) |
| `Keys` (3) | OpenSSH and PuTTY key readers, key object |
| `HostKey` (2) | Host key check, known_hosts pattern matching |
| `Session` (4) | Options, session state, transport closing |
| `Scp` (6), `Sftp` (25), `Shell` (1) | Protocol details of SCP and SFTP; `New-SshShellTransport` connects an SSH channel to PSSomeShellThings |
| `Ssh1` (13) | SSH-1 protocol: packets with CRC-32, 3des, RSA session key exchange, password authentication, session messages |
| `Module` (1) | `Initialize-SshModuleState`: client version and algorithm tables |

## Security notes

- The implementation follows the RFCs and is tested against OpenSSH (Windows server, legacy configuration) and public servers, but it has not been audited. The SSH-1 part is tested against a test server that PuTTY (`plink -1`) also validates.
- SSH-1 (`-AllowSsh1`) does not protect the connection against an active attacker: use it only on an isolated management network.
- Keep `-HostKeyPolicy AcceptNew` or `Strict` (or pinned fingerprints): `None` makes the connection open to interception.
- Passwords and passphrases are taken as `SecureString` / `PSCredential`; they are converted to plain text only when the authentication message or the key derivation is built (.NET does not let PowerShell wipe that copy from memory).

## Tests

The `tests` folder holds the test campaigns (run them with Windows PowerShell 5.1 and PowerShell 7):

| Script | Content | Prerequisites |
|---|---|---|
| `New-SshTestKeys.ps1` | Generates the test user keys in `tests\keys` (ed25519, ecdsa, rsa; OpenSSH, PEM, PKCS#8; with and without passphrase) | Windows OpenSSH client (`ssh-keygen`) |
| `Install-SshTestServer.ps1` / `Uninstall-SshTestServer.ps1` | Local OpenSSH servers: port 22, and port 2222 with old algorithms only; local test account `pssshtest` with a random password; the test keys authorized | Administrator; keys generated first |
| `Test-SshLocal.ps1` | Host keys, authentication (password, every key), every algorithm, legacy algorithms, exec, shell, SCP, SFTP (`-Only` to run some groups) | Test servers started |
| `Test-Ssh1.ps1` | SSH-1 against `Start-Ssh1TestServer.ps1` (started and stopped by the script); PuTTY fingerprint compared with `plink.exe` when installed | None |
| `Test-SshPublicServer.ps1` | Every algorithm against a public server (github.com), without credentials | Internet access, port 22 |

The keys, the password of the test account and the work files stay on the computer (`tests\.gitignore`). The Windows OpenSSH server does not send keyboard-interactive prompts, so the "Keyboard-interactive (handler)" test fails against it.

## License

This project is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).

## Author

Loïc Ade

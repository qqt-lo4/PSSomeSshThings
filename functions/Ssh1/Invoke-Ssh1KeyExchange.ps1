function Invoke-Ssh1KeyExchange {
    <#
    .SYNOPSIS
        Runs the SSH-1 key exchange: server keys, host key check, session key, encryption (internal).

    .DESCRIPTION
        The server sends its host key and a temporary server key (RSA). The host key is checked like
        an SSH-2 "ssh-rsa" key (same known_hosts entry and fingerprints as the RSA key of the
        equipment in SSH-2); the key also gets FingerprintSsh1, the MD5 fingerprint PuTTY shows for
        SSH-1 keys (computed on the modulus and the exponent), which can be pinned too. The client chooses a random session key, sends it encrypted with both
        keys, and both sides switch to 3DES. SSH-1 has no host key signature: the server proves it
        holds the host key by decrypting the session key, which the encrypted SUCCESS reply shows.

    .PARAMETER Session
        SSH session (protocol 1).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    $aMessage = Receive-Ssh1Message $Session
    if ($aMessage[0] -eq 1) { throw (Get-Ssh1DisconnectMessage $Session $aMessage) }
    if ($aMessage[0] -ne 2) { throw "SSH-1 protocol error: public keys expected from $($Session.ComputerName), message $($aMessage[0]) received." }
    $oReader = New-SshReader $aMessage 1
    $aCookie = Read-SshBytes $oReader 8
    $null = Read-SshUInt32 $oReader
    $oServerKey = @{ E = (Read-Ssh1Mpint $oReader); N = (Read-Ssh1Mpint $oReader) }
    $null = Read-SshUInt32 $oReader
    $oHostRsa = @{ E = (Read-Ssh1Mpint $oReader); N = (Read-Ssh1Mpint $oReader) }
    $null = Read-SshUInt32 $oReader
    $iCiphers = Read-SshUInt32 $oReader
    $iAuthentications = Read-SshUInt32 $oReader
    $aCipherNames = @("none", "idea", "des", "3des", "tss", "rc4", "blowfish")
    $aAuthNames = @("", "rhosts", "rsa", "password", "rhosts-rsa", "tis", "kerberos")
    $aServerCiphers = @(for ($i = 0; $i -lt $aCipherNames.Count; $i++) { if ($iCiphers -band (1 -shl $i)) { $aCipherNames[$i] } })
    $aServerAuth = @(for ($i = 1; $i -lt $aAuthNames.Count; $i++) { if ($iAuthentications -band (1 -shl $i)) { $aAuthNames[$i] } })
    $Session.Ssh1.ServerAuthentications = $aServerAuth
    Write-Verbose "SSH-1 server key $(Get-CryptoBitLength $oServerKey.N) bits, host key $(Get-CryptoBitLength $oHostRsa.N) bits; ciphers: $($aServerCiphers -join ', '); authentications: $($aServerAuth -join ', ')."

    # Host key, as an SSH-2 ssh-rsa public key
    $oBlob = New-SshWriter
    Write-SshString $oBlob "ssh-rsa"
    Write-SshMpint $oBlob $oHostRsa.E
    Write-SshMpint $oBlob $oHostRsa.N
    $oHostKey = ConvertFrom-SshPublicKeyBlob $oBlob.ToArray()
    # Fingerprint shown by PuTTY and old OpenSSH for SSH-1 keys: MD5 of the modulus then the exponent
    $aRaw = Join-CryptoBytes (ConvertFrom-CryptoBigInteger $oHostRsa.N) (ConvertFrom-CryptoBigInteger $oHostRsa.E)
    $oHostKey | Add-Member -NotePropertyName FingerprintSsh1 -NotePropertyValue ("MD5:" + (ConvertTo-CryptoHex (Get-CryptoHash MD5 $aRaw) -Separator ":"))
    $Session.HostKey = $oHostKey
    $Session.Algorithms = [pscustomobject]@{
        Kex = "ssh1-rsa (server key $(Get-CryptoBitLength $oServerKey.N) bits)"; HostKey = "ssh-rsa (SSH-1)"
        CipherClientToServer = "3des (SSH-1)"; CipherServerToClient = "3des (SSH-1)"
        MacClientToServer = "crc32 (SSH-1)"; MacServerToClient = "crc32 (SSH-1)"; StrictKex = $false
    }
    Confirm-SshHostKey -Session $Session -HostKey $oHostKey
    if (-not ($iCiphers -band 8)) { throw "$($Session.ComputerName) does not offer the SSH-1 3des cipher (offered: $($aServerCiphers -join ', '))." }

    # Session id: MD5 of the host key modulus, the server key modulus and the cookie
    $aSessionId = Get-CryptoHash MD5 (Join-CryptoBytes (ConvertFrom-CryptoBigInteger $oHostRsa.N) (ConvertFrom-CryptoBigInteger $oServerKey.N) $aCookie)
    $Session.SessionId = $aSessionId
    # Session key: 32 random bytes; none of the three DES keys may be weak
    do {
        $aSessionKey = Get-CryptoRandomBytes 32
        $bWeak = $false
        foreach ($iOffset in 0, 8, 16) {
            $aDesKey = Get-CryptoSubBytes $aSessionKey $iOffset 8
            if ([System.Security.Cryptography.DES]::IsWeakKey($aDesKey) -or [System.Security.Cryptography.DES]::IsSemiWeakKey($aDesKey)) { $bWeak = $true }
        }
    } while ($bWeak)
    $oEncrypted = Protect-Ssh1SessionKey -SessionKey $aSessionKey -SessionId $aSessionId -ServerKey $oServerKey -HostKey $oHostRsa

    # SSH_CMSG_SESSION_KEY: cipher, cookie, encrypted session key, protocol flags
    $oWriter = New-SshWriter 3
    $oWriter.WriteByte(3)
    Write-SshRaw $oWriter $aCookie
    Write-Ssh1Mpint $oWriter $oEncrypted
    Write-SshUInt32 $oWriter 0
    Send-Ssh1Packet $Session $oWriter.ToArray()
    $Session.SendCipher = New-Ssh1Cipher -SessionKey $aSessionKey -Encrypt $true
    $Session.ReceiveCipher = New-Ssh1Cipher -SessionKey $aSessionKey -Encrypt $false
    [Array]::Clear($aSessionKey, 0, $aSessionKey.Length)

    $aReply = Receive-Ssh1Message $Session
    if ($aReply[0] -eq 1) { throw (Get-Ssh1DisconnectMessage $Session $aReply) }
    if ($aReply[0] -ne 14) { throw "SSH-1 key exchange with $($Session.ComputerName) failed (message $($aReply[0]) received)." }
    Write-Verbose "SSH-1 session key accepted, 3des encryption in use."
}

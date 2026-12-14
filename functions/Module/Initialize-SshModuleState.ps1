function Initialize-SshModuleState {
    <#
    .SYNOPSIS
        Initializes the module-wide state of PSSomeSshThings: client version and algorithm tables.

    .DESCRIPTION
        Called once by the module loader. The algorithm lists are given in order of preference.
        Old algorithms (SHA-1, CBC, 1024-bit Diffie-Hellman, ssh-rsa) are implemented for old network
        equipment but only offered with -AllowLegacyAlgorithms or when listed explicitly.

    .OUTPUTS
        None.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    $script:SshClientVersion = "SSH-2.0-PSSomeSshThings_1.0"
    $script:SshRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    # Key exchange: hash and method of each algorithm
    $script:SshKexAlgorithms = [ordered]@{
        "curve25519-sha256"                    = @{ Hash = "SHA256"; Method = "Curve25519" }
        "curve25519-sha256@libssh.org"         = @{ Hash = "SHA256"; Method = "Curve25519" }
        "ecdh-sha2-nistp256"                   = @{ Hash = "SHA256"; Method = "Ecdh"; Curve = "nistp256" }
        "ecdh-sha2-nistp384"                   = @{ Hash = "SHA384"; Method = "Ecdh"; Curve = "nistp384" }
        "ecdh-sha2-nistp521"                   = @{ Hash = "SHA512"; Method = "Ecdh"; Curve = "nistp521" }
        "diffie-hellman-group-exchange-sha256" = @{ Hash = "SHA256"; Method = "DhGex" }
        "diffie-hellman-group16-sha512"        = @{ Hash = "SHA512"; Method = "Dh"; Group = "group16" }
        "diffie-hellman-group14-sha256"        = @{ Hash = "SHA256"; Method = "Dh"; Group = "group14" }
        "diffie-hellman-group14-sha1"          = @{ Hash = "SHA1"; Method = "Dh"; Group = "group14"; Legacy = $true }
        "diffie-hellman-group-exchange-sha1"   = @{ Hash = "SHA1"; Method = "DhGex"; Legacy = $true }
        "diffie-hellman-group1-sha1"           = @{ Hash = "SHA1"; Method = "Dh"; Group = "group1"; Legacy = $true }
    }
    $script:SshHostKeyAlgorithms = [ordered]@{
        "ssh-ed25519"         = @{ KeyType = "ssh-ed25519" }
        "ecdsa-sha2-nistp256" = @{ KeyType = "ecdsa-sha2-nistp256" }
        "ecdsa-sha2-nistp384" = @{ KeyType = "ecdsa-sha2-nistp384" }
        "ecdsa-sha2-nistp521" = @{ KeyType = "ecdsa-sha2-nistp521" }
        "rsa-sha2-512"        = @{ KeyType = "ssh-rsa"; Hash = "SHA512" }
        "rsa-sha2-256"        = @{ KeyType = "ssh-rsa"; Hash = "SHA256" }
        "ssh-rsa"             = @{ KeyType = "ssh-rsa"; Hash = "SHA1"; Legacy = $true }
    }
    $script:SshCiphers = [ordered]@{
        "aes256-ctr" = @{ Algorithm = "AES"; Mode = "CTR"; KeyLength = 32; BlockSize = 16 }
        "aes192-ctr" = @{ Algorithm = "AES"; Mode = "CTR"; KeyLength = 24; BlockSize = 16 }
        "aes128-ctr" = @{ Algorithm = "AES"; Mode = "CTR"; KeyLength = 16; BlockSize = 16 }
        "aes256-cbc" = @{ Algorithm = "AES"; Mode = "CBC"; KeyLength = 32; BlockSize = 16; Legacy = $true }
        "aes192-cbc" = @{ Algorithm = "AES"; Mode = "CBC"; KeyLength = 24; BlockSize = 16; Legacy = $true }
        "aes128-cbc" = @{ Algorithm = "AES"; Mode = "CBC"; KeyLength = 16; BlockSize = 16; Legacy = $true }
        "3des-cbc"   = @{ Algorithm = "TripleDES"; Mode = "CBC"; KeyLength = 24; BlockSize = 8; Legacy = $true }
    }
    $script:SshMacs = [ordered]@{
        "hmac-sha2-256-etm@openssh.com" = @{ Hash = "SHA256"; KeyLength = 32; Length = 32; Etm = $true }
        "hmac-sha2-512-etm@openssh.com" = @{ Hash = "SHA512"; KeyLength = 64; Length = 64; Etm = $true }
        "hmac-sha2-256"                 = @{ Hash = "SHA256"; KeyLength = 32; Length = 32; Etm = $false }
        "hmac-sha2-512"                 = @{ Hash = "SHA512"; KeyLength = 64; Length = 64; Etm = $false }
        "hmac-sha1-etm@openssh.com"     = @{ Hash = "SHA1"; KeyLength = 20; Length = 20; Etm = $true; Legacy = $true }
        "hmac-sha1"                     = @{ Hash = "SHA1"; KeyLength = 20; Length = 20; Etm = $false; Legacy = $true }
    }
    # Diffie-Hellman groups (RFC 2409 Oakley group 2, RFC 3526 groups 14 and 16), generator 2
    $oStyle = [System.Globalization.NumberStyles]::AllowHexSpecifier
    $script:SshDhGroups = @{
        group1  = [bigint]::Parse("0FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", $oStyle)
        group14 = [bigint]::Parse("0FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", $oStyle)
        group16 = [bigint]::Parse("0FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF", $oStyle)
    }
    # SSH-1 (only with -AllowSsh1): software name sent after "SSH-1.x-", CRC-32 table (polynomial 0xEDB88320)
    $script:Ssh1ClientSoftware = "PSSomeSshThings_1.0"
    $script:Ssh1CrcTable = New-Object long[] 256
    for ($i = 0; $i -lt 256; $i++) {
        $iValue = [long]$i
        for ($iBit = 0; $iBit -lt 8; $iBit++) {
            if ($iValue -band 1) { $iValue = 0xEDB88320L -bxor ($iValue -shr 1) } else { $iValue = $iValue -shr 1 }
        }
        $script:Ssh1CrcTable[$i] = $iValue
    }
    $script:SshMaxPacket = 262144
    $script:SshWindowSize = 2097152
    $script:SshMaxDataPacket = 32768
}

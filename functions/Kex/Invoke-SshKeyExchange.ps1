function Invoke-SshKeyExchange {
    <#
    .SYNOPSIS
        Runs a key exchange: algorithm negotiation, Diffie-Hellman, host key check, new keys (internal).

    .DESCRIPTION
        Used for the first exchange and for re-keying. When the server started the re-keying, its
        KEXINIT is passed in ServerKexInit.

    .PARAMETER Session
        SSH session.

    .PARAMETER ServerKexInit
        Server KEXINIT already received (re-keying started by the server).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param(
        $Session,
        [byte[]]$ServerKexInit
    )
    $Session.InKex = $true
    try {
        $aClientKexInit = New-SshKexInitPayload $Session
        Send-SshPacket $Session $aClientKexInit
        if ($null -eq $ServerKexInit) { $ServerKexInit = Receive-SshKexPacket $Session @(20) }
        $oServer = Read-SshKexInit $ServerKexInit
        $oOptions = $Session.Options
        $sName = $Session.ComputerName

        if ($Session.KexCount -eq 0) {
            $Session.StrictKex = $oServer.Kex -contains "kex-strict-s-v00@openssh.com"
            if ($Session.StrictKex) { Write-Verbose "Strict key exchange (Terrapin protection) enabled." }
        }
        $sKex = Select-SshAlgorithm $oOptions.KexAlgorithms $oServer.Kex "key exchange" $sName
        $sHostKey = Select-SshAlgorithm (Get-SshHostKeyAlgorithmOrder $Session) $oServer.HostKey "host key" $sName
        $sCipherC2S = Select-SshAlgorithm $oOptions.Ciphers $oServer.CipherClientToServer "cipher (client to server)" $sName
        $sCipherS2C = Select-SshAlgorithm $oOptions.Ciphers $oServer.CipherServerToClient "cipher (server to client)" $sName
        $sMacC2S = Select-SshAlgorithm $oOptions.Macs $oServer.MacClientToServer "MAC (client to server)" $sName
        $sMacS2C = Select-SshAlgorithm $oOptions.Macs $oServer.MacServerToClient "MAC (server to client)" $sName
        $null = Select-SshAlgorithm @("none") $oServer.CompressionC2S "compression" $sName
        $null = Select-SshAlgorithm @("none") $oServer.CompressionS2C "compression" $sName
        Write-Verbose "Algorithms: $sKex, $sHostKey, $sCipherC2S / $sCipherS2C, $sMacC2S / $sMacS2C"

        # A wrong guess of the server means its first key exchange packet must be ignored
        if ($oServer.FirstKexPacketFollows -and ($oServer.Kex[0] -ne $sKex -or $oServer.HostKey[0] -ne $sHostKey)) {
            $null = Receive-SshPacket $Session
        }

        $oKexDef = $script:SshKexAlgorithms[$sKex]
        $hExchange = @{
            Session = $Session; HashAlgorithm = $oKexDef.Hash; Definition = $oKexDef
            ClientKexInit = $aClientKexInit; ServerKexInit = $ServerKexInit
        }
        $oResult = switch ($oKexDef.Method) {
            "Curve25519" { Invoke-SshKexCurve25519 @hExchange }
            "Ecdh"       { Invoke-SshKexEcdh @hExchange }
            "Dh"         { Invoke-SshKexDh @hExchange }
            "DhGex"      { Invoke-SshKexDhGex @hExchange }
        }

        # Host key: signature of the exchange hash, then known_hosts / pinned fingerprint
        $oHostKey = ConvertFrom-SshPublicKeyBlob $oResult.HostKeyBlob
        if (-not (Test-SshSignature -PublicKey $oHostKey -Data $oResult.ExchangeHash -Signature $oResult.Signature -Algorithm $sHostKey)) {
            throw "The host key signature of $sName is invalid: possible man-in-the-middle attack. Connection closed."
        }
        if ($Session.KexCount -eq 0) {
            $Session.HostKey = $oHostKey
            Confirm-SshHostKey -Session $Session -HostKey $oHostKey
            $Session.SessionId = $oResult.ExchangeHash
        } elseif (-not (Test-CryptoBytesEqual $oHostKey.Blob $Session.HostKey.Blob)) {
            throw "The host key of $sName changed during the session. Connection closed."
        }

        # New keys (RFC 4253 section 7.2)
        $oC2S = $script:SshCiphers[$sCipherC2S]; $oS2C = $script:SshCiphers[$sCipherS2C]
        $oMacC2S = $script:SshMacs[$sMacC2S]; $oMacS2C = $script:SshMacs[$sMacS2C]
        $hKeys = @{ K = $oResult.SharedSecret; H = $oResult.ExchangeHash; SessionId = $Session.SessionId; Hash = $oKexDef.Hash }
        $aIvC2S = Get-SshDerivedKey @hKeys -Letter "A" -Length $oC2S.BlockSize
        $aIvS2C = Get-SshDerivedKey @hKeys -Letter "B" -Length $oS2C.BlockSize
        $aKeyC2S = Get-SshDerivedKey @hKeys -Letter "C" -Length $oC2S.KeyLength
        $aKeyS2C = Get-SshDerivedKey @hKeys -Letter "D" -Length $oS2C.KeyLength
        $aMacKeyC2S = Get-SshDerivedKey @hKeys -Letter "E" -Length $oMacC2S.KeyLength
        $aMacKeyS2C = Get-SshDerivedKey @hKeys -Letter "F" -Length $oMacS2C.KeyLength

        Send-SshPacket $Session ([byte[]]@(21))
        Close-SshCryptoState $Session "Send"
        $Session.SendCipher = New-CryptoCipher -Algorithm $oC2S.Algorithm -Mode $oC2S.Mode -Key $aKeyC2S -InitializationVector $aIvC2S
        $Session.SendCtrNative = if ($oC2S.Mode -eq "CTR") { Get-CryptoNativeType -Name "AesCtr" } else { $null }
        $Session.SendBlockSize = [Math]::Max(8, $oC2S.BlockSize)
        $Session.SendMac = @{ Hmac = (New-CryptoHmac $oMacC2S.Hash $aMacKeyC2S); Length = $oMacC2S.Length; Etm = $oMacC2S.Etm }
        if ($Session.StrictKex) { $Session.SendSequence = 0 }

        $null = Receive-SshKexPacket $Session @(21)
        Close-SshCryptoState $Session "Receive"
        $Session.ReceiveCipher = New-CryptoCipher -Algorithm $oS2C.Algorithm -Mode $oS2C.Mode -Key $aKeyS2C -InitializationVector $aIvS2C -Decrypt
        $Session.ReceiveCtrNative = if ($oS2C.Mode -eq "CTR") { Get-CryptoNativeType -Name "AesCtr" } else { $null }
        $Session.ReceiveBlockSize = [Math]::Max(8, $oS2C.BlockSize)
        $Session.ReceiveMac = @{ Hmac = (New-CryptoHmac $oMacS2C.Hash $aMacKeyS2C); Length = $oMacS2C.Length; Etm = $oMacS2C.Etm }
        if ($Session.StrictKex) { $Session.ReceiveSequence = 0 }

        $Session.Algorithms = [pscustomobject]@{
            Kex = $sKex; HostKey = $sHostKey; CipherClientToServer = $sCipherC2S; CipherServerToClient = $sCipherS2C
            MacClientToServer = $sMacC2S; MacServerToClient = $sMacS2C; StrictKex = $Session.StrictKex
        }
        $Session.KexCount++
        $Session.BytesSinceKex = 0
        $Session.LastKex = Get-Date
    } finally {
        $Session.InKex = $false
    }
}

function ConvertFrom-SshOpenSshKey {
    <#
    .SYNOPSIS
        Reads an OpenSSH private key ("openssh-key-v1"), protected or not (internal).

    .PARAMETER Text
        Key text.

    .PARAMETER Passphrase
        Passphrase (SecureString or string).

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.Key).

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string]$Text, $Passphrase)
    $oMatch = [regex]::Match($Text, '-----BEGIN OPENSSH PRIVATE KEY-----(.*?)-----END OPENSSH PRIVATE KEY-----', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    $aData = [Convert]::FromBase64String(($oMatch.Groups[1].Value -replace '\s', ''))
    $sMagic = [System.Text.Encoding]::ASCII.GetString($aData, 0, 15)
    if ($sMagic -ne "openssh-key-v1`0") { throw "Invalid OpenSSH private key." }
    $oReader = New-SshReader $aData 15
    $sCipher = Read-SshText $oReader
    $sKdf = Read-SshText $oReader
    $aKdfOptions = Read-SshBytes $oReader
    $iKeys = Read-SshUInt32 $oReader
    if ($iKeys -lt 1) { throw "The OpenSSH key file contains no key." }
    for ($i = 0; $i -lt $iKeys; $i++) { $null = Read-SshBytes $oReader }
    $aPrivate = Read-SshBytes $oReader

    if ($sCipher -ne "none") {
        $aPass = ConvertTo-CryptoPassphraseBytes $Passphrase
        if ($null -eq $aPass -or $aPass.Length -eq 0) { throw "This OpenSSH key is protected: a passphrase is needed (-Passphrase / -KeyPassphrase)." }
        if ($sKdf -ne "bcrypt") { throw "Unsupported OpenSSH key derivation: $sKdf." }
        $oOptions = New-SshReader $aKdfOptions
        $aSalt = Read-SshBytes $oOptions
        $iRounds = [int](Read-SshUInt32 $oOptions)
        $hCiphers = @{
            "aes256-ctr" = @("CTR", 32); "aes192-ctr" = @("CTR", 24); "aes128-ctr" = @("CTR", 16)
            "aes256-cbc" = @("CBC", 32); "aes192-cbc" = @("CBC", 24); "aes128-cbc" = @("CBC", 16)
        }
        if (-not $hCiphers.ContainsKey($sCipher)) { throw "Unsupported OpenSSH key cipher: $sCipher (re-encrypt the key with ssh-keygen -p -Z aes256-ctr)." }
        $sMode, $iKeyLength = $hCiphers[$sCipher]
        $aDerived = Invoke-CryptoBcryptPbkdf -Password $aPass -Salt $aSalt -Length ($iKeyLength + 16) -Rounds $iRounds
        $oCipher = New-CryptoCipher -Algorithm AES -Mode $sMode -Key (Get-CryptoSubBytes $aDerived 0 $iKeyLength) -InitializationVector (Get-CryptoSubBytes $aDerived $iKeyLength 16) -Decrypt
        $aPrivate = Invoke-CryptoCipher $oCipher $aPrivate
    }

    $oPriv = New-SshReader $aPrivate
    $iCheck1 = Read-SshUInt32 $oPriv
    $iCheck2 = Read-SshUInt32 $oPriv
    if ($iCheck1 -ne $iCheck2) { throw "Wrong passphrase for the OpenSSH key." }
    $sType = Read-SshText $oPriv
    switch -Regex ($sType) {
        '^ssh-ed25519$' {
            $aPublic = Read-SshBytes $oPriv
            $aSecret = Read-SshBytes $oPriv
            $oKey = [pscustomobject]@{ PSTypeName = "PSSomeCryptoThings.PrivateKey"; Algorithm = "Ed25519"; Seed = (Get-CryptoSubBytes $aSecret 0 32); PublicKey = $aPublic }
        }
        '^ecdsa-sha2-(nistp256|nistp384|nistp521)$' {
            $sCurve = Read-SshText $oPriv
            $aPublic = Read-SshBytes $oPriv
            $oD = Read-SshMpint $oPriv
            $oKey = [pscustomobject]@{ PSTypeName = "PSSomeCryptoThings.PrivateKey"; Algorithm = "ECDSA"; Curve = $sCurve; D = $oD; PublicKey = $aPublic }
        }
        '^ssh-rsa$' {
            $oN = Read-SshMpint $oPriv; $oE = Read-SshMpint $oPriv; $oD = Read-SshMpint $oPriv
            $oIqmp = Read-SshMpint $oPriv; $oP = Read-SshMpint $oPriv; $oQ = Read-SshMpint $oPriv
            $oKey = [pscustomobject]@{
                PSTypeName = "PSSomeCryptoThings.PrivateKey"; Algorithm = "RSA"
                N = $oN; E = $oE; D = $oD; P = $oP; Q = $oQ
                DP = [bigint]::Remainder($oD, $oP - 1); DQ = [bigint]::Remainder($oD, $oQ - 1); QInv = $oIqmp
            }
        }
        default { throw "Unsupported OpenSSH key type: $sType." }
    }
    $sComment = Read-SshText $oPriv
    return (New-SshKeyObject -PrivateKey $oKey -Comment $sComment -Format "OpenSSH")
}

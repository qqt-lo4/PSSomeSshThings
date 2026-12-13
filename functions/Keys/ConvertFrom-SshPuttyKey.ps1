function ConvertFrom-SshPuttyKey {
    <#
    .SYNOPSIS
        Reads a PuTTY private key (PPK version 2 or 3), protected or not (internal).

    .DESCRIPTION
        Version 2: key derived with SHA-1 from the passphrase, MAC HMAC-SHA1.
        Version 3: key, IV and MAC key derived with Argon2 (parameters in the file), MAC HMAC-SHA256.
        The MAC is checked in both cases (wrong passphrase or altered file).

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
    $aLines = @($Text -split "\r?\n")
    $hFields = @{}
    $aPublicLines = @(); $aPrivateLines = @()
    for ($i = 0; $i -lt $aLines.Count; $i++) {
        if ($aLines[$i] -notmatch '^([A-Za-z0-9\-]+):\s?(.*)$') { continue }
        $sName = $Matches[1]; $sValue = $Matches[2].Trim()
        if ($sName -eq "Public-Lines") { $aPublicLines = $aLines[($i + 1)..($i + [int]$sValue)]; $i += [int]$sValue; continue }
        if ($sName -eq "Private-Lines") { $aPrivateLines = $aLines[($i + 1)..($i + [int]$sValue)]; $i += [int]$sValue; continue }
        $hFields[$sName] = $sValue
    }
    $sHeader = @($hFields.Keys | Where-Object { $_ -like "PuTTY-User-Key-File-*" })[0]
    $iVersion = [int]($sHeader -replace '\D', '')
    if ($iVersion -notin 2, 3) { throw "Unsupported PuTTY key version: $iVersion." }
    $sType = $hFields[$sHeader]
    $sEncryption = $hFields["Encryption"]
    $sComment = [string]$hFields["Comment"]
    $aPublic = [Convert]::FromBase64String((($aPublicLines | ForEach-Object { $_.Trim() }) -join ""))
    $aPrivate = [Convert]::FromBase64String((($aPrivateLines | ForEach-Object { $_.Trim() }) -join ""))
    $aPass = ConvertTo-CryptoPassphraseBytes $Passphrase
    if ($null -eq $aPass) { $aPass = New-Object byte[] 0 }

    if ($sEncryption -ne "none" -and $sEncryption -ne "aes256-cbc") { throw "Unsupported PuTTY key encryption: $sEncryption." }
    if ($sEncryption -eq "aes256-cbc" -and $aPass.Length -eq 0) { throw "This PuTTY key is protected: a passphrase is needed (-Passphrase / -KeyPassphrase)." }

    if ($iVersion -eq 3) {
        if ($sEncryption -eq "aes256-cbc") {
            $aMaterial = Invoke-CryptoArgon2 -Type $hFields["Key-Derivation"] -Password $aPass -Salt (ConvertFrom-CryptoHex $hFields["Argon2-Salt"]) `
                -Iterations ([int]$hFields["Argon2-Passes"]) -MemoryKiB ([int]$hFields["Argon2-Memory"]) -Parallelism ([int]$hFields["Argon2-Parallelism"]) -Length 80
            $aKey = Get-CryptoSubBytes $aMaterial 0 32
            $aIV = Get-CryptoSubBytes $aMaterial 32 16
            $aMacKey = Get-CryptoSubBytes $aMaterial 48 32
        } else {
            $aMacKey = New-Object byte[] 0
        }
        $sMacHash = "SHA256"
    } else {
        if ($sEncryption -eq "aes256-cbc") {
            $aKey = Get-CryptoSubBytes (Join-CryptoBytes (Get-CryptoHash SHA1 (Join-CryptoBytes ([byte[]]@(0, 0, 0, 0)) $aPass)) (Get-CryptoHash SHA1 (Join-CryptoBytes ([byte[]]@(0, 0, 0, 1)) $aPass))) 0 32
            $aIV = New-Object byte[] 16
        }
        $aMacKey = Get-CryptoHash SHA1 (Join-CryptoBytes ([System.Text.Encoding]::ASCII.GetBytes("putty-private-key-file-mac-key")) $aPass)
        $sMacHash = "SHA1"
    }
    if ($sEncryption -eq "aes256-cbc") {
        $oCipher = New-CryptoCipher -Algorithm AES -Mode CBC -Key $aKey -InitializationVector $aIV -Decrypt
        $aPrivate = Invoke-CryptoCipher $oCipher $aPrivate
    }
    $oMacData = New-SshWriter
    Write-SshString $oMacData $sType
    Write-SshString $oMacData $sEncryption
    Write-SshString $oMacData $sComment
    Write-SshString $oMacData $aPublic
    Write-SshString $oMacData $aPrivate
    $aMac = Get-CryptoHmac $sMacHash $aMacKey $oMacData.ToArray()
    if ((ConvertTo-CryptoHex $aMac) -ne $hFields["Private-MAC"].ToLowerInvariant()) {
        if ($sEncryption -eq "none") { throw "The PuTTY key file is damaged (MAC check failed)." }
        throw "Wrong passphrase for the PuTTY key (or damaged file)."
    }

    $oPublic = ConvertFrom-SshPublicKeyBlob $aPublic
    $oPriv = New-SshReader $aPrivate
    switch -Regex ($sType) {
        '^ssh-ed25519$' {
            $aSeed = Read-SshBytes $oPriv
            $oKey = [pscustomobject]@{ PSTypeName = "PSSomeCryptoThings.PrivateKey"; Algorithm = "Ed25519"; Seed = $aSeed; PublicKey = $oPublic.PublicKey }
        }
        '^ecdsa-sha2-' {
            $oD = Read-SshMpint $oPriv
            $oKey = [pscustomobject]@{ PSTypeName = "PSSomeCryptoThings.PrivateKey"; Algorithm = "ECDSA"; Curve = $oPublic.Curve; D = $oD; PublicKey = $oPublic.PublicKey }
        }
        '^ssh-rsa$' {
            $oD = Read-SshMpint $oPriv; $oP = Read-SshMpint $oPriv; $oQ = Read-SshMpint $oPriv; $oIqmp = Read-SshMpint $oPriv
            $oKey = [pscustomobject]@{
                PSTypeName = "PSSomeCryptoThings.PrivateKey"; Algorithm = "RSA"
                N = $oPublic.N; E = $oPublic.E; D = $oD; P = $oP; Q = $oQ
                DP = [bigint]::Remainder($oD, $oP - 1); DQ = [bigint]::Remainder($oD, $oQ - 1); QInv = $oIqmp
            }
        }
        default { throw "Unsupported PuTTY key type: $sType." }
    }
    return (New-SshKeyObject -PrivateKey $oKey -Comment $sComment -Format "PuTTY PPK v$iVersion")
}

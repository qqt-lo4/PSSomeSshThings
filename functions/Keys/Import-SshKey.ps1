function Import-SshKey {
    <#
    .SYNOPSIS
        Reads an SSH private key file, to authenticate with New-SshSession -Key.

    .DESCRIPTION
        Supported formats:
          - OpenSSH ("BEGIN OPENSSH PRIVATE KEY"), protected or not (bcrypt_pbkdf + AES-CTR/CBC)
          - PEM PKCS#1 RSA, SEC 1 EC, PKCS#8 (RSA, EC, Ed25519), encrypted or not
          - PuTTY PPK version 2 and 3 (version 3 protected by Argon2: needs the native helper of
            PSSomeCryptoThings)
        Key types: ssh-ed25519, ecdsa-sha2-nistp256/384/521, ssh-rsa.

        Decrypting a protected OpenSSH key costs a key derivation (bcrypt): import the key once and
        pass the object to every New-SshSession rather than the file.

    .PARAMETER Path
        Key file.

    .PARAMETER Text
        Key text, instead of Path.

    .PARAMETER Passphrase
        Passphrase of a protected key (SecureString, or string).

    .OUTPUTS
        PSCustomObject (PSSomeSshThings.Key): KeyType, Bits, Fingerprint, Comment, PublicKey
        (authorized_keys line), PublicKeyBlob, Format, PrivateKey.

    .EXAMPLE
        $oKey = Import-SshKey "$HOME\.ssh\id_ed25519" -Passphrase (Read-Host -AsSecureString "Passphrase")
        $oKey.PublicKey

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding(DefaultParameterSetName = "Path")]
    Param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = "Path")]
        [string]$Path,
        [Parameter(Mandatory, ParameterSetName = "Text")]
        [string]$Text,
        [object]$Passphrase
    )
    if ($PSCmdlet.ParameterSetName -eq "Path") {
        $sFull = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
        $Text = [System.IO.File]::ReadAllText($sFull)
    }
    if ($Text -match '^\s*PuTTY-User-Key-File-(\d+):') {
        return (ConvertFrom-SshPuttyKey -Text $Text -Passphrase $Passphrase)
    }
    if ($Text -match '-----BEGIN OPENSSH PRIVATE KEY-----') {
        return (ConvertFrom-SshOpenSshKey -Text $Text -Passphrase $Passphrase)
    }
    if ($Text -match '-----BEGIN [A-Z ]*PRIVATE KEY-----') {
        $oPrivate = Import-CryptoPrivateKey -Text $Text -Passphrase $Passphrase
        return (New-SshKeyObject -PrivateKey $oPrivate -Comment "" -Format "PEM")
    }
    throw "Unknown private key format (OpenSSH, PEM / PKCS#8 or PuTTY PPK expected)."
}

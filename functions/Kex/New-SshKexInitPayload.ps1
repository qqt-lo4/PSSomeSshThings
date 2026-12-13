function New-SshKexInitPayload {
    <#
    .SYNOPSIS
        Builds the client KEXINIT message (internal).

    .DESCRIPTION
        On the first key exchange the client also announces "ext-info-c" (to receive the signature
        algorithms the server accepts) and "kex-strict-c-v00@openssh.com" (strict key exchange,
        protection against the Terrapin attack, CVE-2023-48795).

    .PARAMETER Session
        SSH session.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    $oOptions = $Session.Options
    $oWriter = New-SshWriter 20
    $aCookie = New-Object byte[] 16
    $script:SshRng.GetBytes($aCookie)
    Write-SshRaw $oWriter $aCookie
    $aKex = @($oOptions.KexAlgorithms)
    if ($Session.KexCount -eq 0) { $aKex += @("ext-info-c", "kex-strict-c-v00@openssh.com") }
    Write-SshNameList $oWriter $aKex
    Write-SshNameList $oWriter (Get-SshHostKeyAlgorithmOrder $Session)
    Write-SshNameList $oWriter $oOptions.Ciphers
    Write-SshNameList $oWriter $oOptions.Ciphers
    Write-SshNameList $oWriter $oOptions.Macs
    Write-SshNameList $oWriter $oOptions.Macs
    Write-SshNameList $oWriter @("none")
    Write-SshNameList $oWriter @("none")
    Write-SshNameList $oWriter @()
    Write-SshNameList $oWriter @()
    Write-SshBoolean $oWriter $false
    Write-SshUInt32 $oWriter 0
    return ,$oWriter.ToArray()
}

<#
    Transport-level test against a public SSH server (github.com by default): for each algorithm,
    key exchange, host key signature, encrypted service request and "none" authentication (the server
    answers with the list of its methods). No credentials are sent. Needs Internet access on port 22.
#>
Param([string]$HostName = "github.com", [int]$Port = 22)
Import-Module (Join-Path $PSScriptRoot "..\PSSomeSshThings.psd1") -Force
$m = Get-Module PSSomeSshThings
$aCases = @(
    @{ Kex = "curve25519-sha256" }, @{ Kex = "curve25519-sha256@libssh.org" },
    @{ Kex = "ecdh-sha2-nistp256" }, @{ Kex = "ecdh-sha2-nistp384" }, @{ Kex = "ecdh-sha2-nistp521" },
    @{ Kex = "diffie-hellman-group-exchange-sha256" }, @{ Kex = "diffie-hellman-group16-sha512" },
    @{ Kex = "diffie-hellman-group14-sha256" },
    @{ HostKey = "ssh-ed25519" }, @{ HostKey = "ecdsa-sha2-nistp256" }, @{ HostKey = "rsa-sha2-512" }, @{ HostKey = "rsa-sha2-256" },
    @{ Cipher = "aes256-ctr" }, @{ Cipher = "aes192-ctr" }, @{ Cipher = "aes128-ctr" },
    @{ Mac = "hmac-sha2-256-etm@openssh.com" }, @{ Mac = "hmac-sha2-512-etm@openssh.com" }, @{ Mac = "hmac-sha2-256" }, @{ Mac = "hmac-sha2-512" }
)
$iBad = 0
foreach ($hCase in $aCases) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $sResult = & $m {
        param($hCase, $HostName, $Port)
        $hOpt = @{ HostKeyPolicy = "None" }
        if ($hCase.Kex) { $hOpt.KexAlgorithms = $hCase.Kex }
        if ($hCase.HostKey) { $hOpt.HostKeyAlgorithms = $hCase.HostKey }
        if ($hCase.Cipher) { $hOpt.Ciphers = $hCase.Cipher }
        if ($hCase.Mac) { $hOpt.MacAlgorithms = $hCase.Mac }
        $oOptions = New-SshOptions @hOpt
        $oSession = New-SshSessionState -ComputerName $HostName -Port $Port -Options $oOptions
        try {
            Connect-SshTransport $oSession 3>$null
            $oReq = New-SshWriter 5; Write-SshString $oReq "ssh-userauth"
            Send-SshPacket $oSession $oReq.ToArray()
            $aAnswer = Receive-SshMessage $oSession
            while ($aAnswer[0] -eq 7) { $aAnswer = Receive-SshMessage $oSession }
            if ($aAnswer[0] -ne 6) { return "FAIL: service answer $($aAnswer[0])" }
            $oAuth = New-SshWriter 50; Write-SshString $oAuth "git"; Write-SshString $oAuth "ssh-connection"; Write-SshString $oAuth "none"
            Send-SshPacket $oSession $oAuth.ToArray()
            $aAnswer = Receive-SshMessage $oSession
            while ($aAnswer[0] -in 7, 53) { $aAnswer = Receive-SshMessage $oSession }
            if ($aAnswer[0] -ne 51) { return "FAIL: auth answer $($aAnswer[0])" }
            $oR = New-SshReader $aAnswer 1
            return "OK  [$($oSession.Algorithms.Kex) | $($oSession.Algorithms.HostKey) | $($oSession.Algorithms.CipherClientToServer) | $($oSession.Algorithms.MacClientToServer)] methods=$(Read-SshText $oR)"
        } catch {
            return "FAIL: $_ @ $($_.InvocationInfo.ScriptName | Split-Path -Leaf):$($_.InvocationInfo.ScriptLineNumber)"
        } finally {
            Remove-SshSession $oSession
        }
    } $hCase $HostName $Port
    if ($sResult -notlike "OK*") { $iBad++ }
    "{0,-38} {1,5:n1}s {2}" -f (@($hCase.Values)[0]), $sw.Elapsed.TotalSeconds, $sResult
}
"$iBad failure(s) / $($aCases.Count)"

<#
    Full test campaign of PSSomeSshThings against the local OpenSSH servers of Install-SshTestServer.ps1
    (port 22, and port 2222 with old algorithms only).

    Prerequisites: New-SshTestKeys.ps1 (as the user), then Install-SshTestServer.ps1 (as administrator),
    and the services sshd and sshd-legacy started.

    -Only runs some groups: hostkey, auth, algo, legacy, exec, shell, scp, sftp
    (with powershell -Command for several: & .\Test-SshLocal.ps1 -Only exec, shell).

    Known server limitation: the Windows OpenSSH server does not send keyboard-interactive prompts,
    so "Keyboard-interactive (handler)" fails against it.
#>
Param(
    [string[]]$Only,
    [string]$KeyFolder = (Join-Path $PSScriptRoot "keys"),
    [string]$PasswordFile = (Join-Path $PSScriptRoot "pssshtest.password.txt")
)
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "..\PSSomeSshThings.psd1") -Force
$sKeys = $KeyFolder
$sWork = Join-Path $PSScriptRoot "work\local"
Remove-Item $sWork -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $sWork -Force | Out-Null
$sKnown = Join-Path $sWork "known_hosts"
$oCred = New-Object pscredential "pssshtest", (ConvertTo-SecureString ([IO.File]::ReadAllText($PasswordFile)) -AsPlainText -Force)
$ssPass = ConvertTo-SecureString "test-passphrase" -AsPlainText -Force
$hCommon = @{ ComputerName = "localhost"; KnownHostsPath = $sKnown; HostKeyPolicy = "AcceptNew"; WarningAction = "SilentlyContinue" }

$script:aResults = New-Object System.Collections.Generic.List[object]
function Test-Case([string]$Group, [string]$Name, [scriptblock]$Body) {
    if ($Only -and $Group -notin $Only) { return }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $sDetail = & $Body
        $bOk = $true
    } catch {
        $bOk = $false
        $sDetail = "$_ @ $(if ($_.InvocationInfo.ScriptName) { Split-Path $_.InvocationInfo.ScriptName -Leaf }):$($_.InvocationInfo.ScriptLineNumber)"
    }
    $o = [pscustomobject]@{ Group = $Group; Name = $Name; Ok = $bOk; Sec = [Math]::Round($sw.Elapsed.TotalSeconds, 1); Detail = "$sDetail" }
    $script:aResults.Add($o)
    "{0,-6} {1,-9} {2,-42} {3,5:n1}s {4}" -f $(if ($bOk) { "OK" } else { "FAIL" }), $Group, $Name, $o.Sec, $(($sOne = "$sDetail" -replace "\s+", " ").Substring(0, [Math]::Min(200, $sOne.Length))) | Write-Host
}
function Assert($bCondition, [string]$Message) { if (-not $bCondition) { throw "Assertion failed: $Message" } }
function Use-Session([hashtable]$Extra, [scriptblock]$Body) {
    $h = $hCommon.Clone(); foreach ($k in $Extra.Keys) { $h[$k] = $Extra[$k] }
    $s = New-SshSession @h
    try { & $Body $s } finally { Remove-SshSession $s }
}

# ---------------------------------------------------------------- known_hosts
Test-Case "hostkey" "Strict on empty known_hosts refuses" {
    try { Use-Session @{ Credential = $oCred; HostKeyPolicy = "Strict" } { }; throw "connected" } catch { Assert ("$_" -match "Unknown host key") "$_"; "refused" }
}
Test-Case "hostkey" "AcceptNew adds the key" {
    Use-Session @{ Credential = $oCred } { param($s) }
    $aLines = @(Get-Content $sKnown)
    Assert ($aLines.Count -ge 1) "no line"
    "$($aLines.Count) line(s): $($aLines[0].Substring(0, 30))..."
}
Test-Case "hostkey" "Strict with known key connects" {
    Use-Session @{ Credential = $oCred; HostKeyPolicy = "Strict" } { param($s) $s.HostKeyFingerprint }
}
Test-Case "hostkey" "Pinned fingerprint (Get-SshHostKey)" {
    $oKey = Get-SshHostKey localhost
    Use-Session @{ Credential = $oCred; HostKeyFingerprint = $oKey.Fingerprint } { param($s) $oKey.Fingerprint }
}
Test-Case "hostkey" "Get-SshHostKey: no PuTTY SSH-1 fingerprint for an SSH-2 server" {
    $oKey = Get-SshHostKey localhost
    Assert ($null -eq $oKey.FingerprintSsh1) "FingerprintSsh1 '$($oKey.FingerprintSsh1)'"
    "$($oKey.KeyType) $($oKey.Fingerprint)"
}
Test-Case "hostkey" "Wrong pinned fingerprint refused" {
    try { Use-Session @{ Credential = $oCred; HostKeyFingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } { }; throw "connected" } catch { Assert ("$_" -match "does not match") "$_"; "refused" }
}
Test-Case "hostkey" "Changed key detected" {
    $sChanged = Join-Path $sWork "known_hosts_changed"
    $sOther = (Get-Content (Join-Path $sKeys "ed25519.pub")) -split " "
    Set-Content $sChanged "localhost $($sOther[0]) $($sOther[1])"
    try { $s = New-SshSession -ComputerName localhost -KnownHostsPath $sChanged -Credential $oCred -HostKeyAlgorithms ssh-ed25519; Remove-SshSession $s; throw "connected" } catch { Assert ("$_" -match "CHANGED") "$_"; "refused" }
}

# ---------------------------------------------------------------- authentication
Test-Case "auth" "Password" {
    Use-Session @{ Credential = $oCred } { param($s) (Invoke-SshCommand $s "whoami" -OutputOnly) -join "" }
}
Test-Case "auth" "Wrong password refused" {
    $oBad = New-Object pscredential "pssshtest", (ConvertTo-SecureString "wrong-password" -AsPlainText -Force)
    try { Use-Session @{ Credential = $oBad } { }; throw "connected" } catch { Assert ("$_" -match "auth|denied|refus|fail" ) "$_"; "refused: $_" }
}
Test-Case "auth" "Keyboard-interactive (handler)" {
    $sPlain = $oCred.GetNetworkCredential().Password
    $sbHandler = { param($Name, $Instruction, $Prompts) foreach ($p in $Prompts) { $sPlain } }.GetNewClosure()
    Use-Session @{ UserName = "pssshtest"; KeyboardInteractiveHandler = $sbHandler } { param($s) (Invoke-SshCommand $s "whoami" -OutputOnly) -join "" }
}
foreach ($oFile in Get-ChildItem $sKeys -Exclude *.pub) {
    $hAuth = @{ UserName = "pssshtest"; KeyFile = $oFile.FullName }
    if ($oFile.Name -like "*-enc") { $hAuth.KeyPassphrase = $ssPass }
    Test-Case "auth" "Key $($oFile.Name)" { Use-Session $hAuth { param($s) (Invoke-SshCommand $s 'whoami' -OutputOnly) -join '' } }.GetNewClosure()
}

# ---------------------------------------------------------------- algorithms (port 22)
$aAlgo = @(
    @{ KexAlgorithms = "curve25519-sha256" }, @{ KexAlgorithms = "curve25519-sha256@libssh.org" },
    @{ KexAlgorithms = "ecdh-sha2-nistp256" }, @{ KexAlgorithms = "ecdh-sha2-nistp384" }, @{ KexAlgorithms = "ecdh-sha2-nistp521" },
    @{ KexAlgorithms = "diffie-hellman-group-exchange-sha256" }, @{ KexAlgorithms = "diffie-hellman-group16-sha512" }, @{ KexAlgorithms = "diffie-hellman-group14-sha256" },
    @{ HostKeyAlgorithms = "ssh-ed25519" }, @{ HostKeyAlgorithms = "ecdsa-sha2-nistp256" }, @{ HostKeyAlgorithms = "rsa-sha2-512" }, @{ HostKeyAlgorithms = "rsa-sha2-256" },
    @{ Ciphers = "aes128-ctr" }, @{ Ciphers = "aes192-ctr" }, @{ Ciphers = "aes256-ctr" },
    @{ MacAlgorithms = "hmac-sha2-256-etm@openssh.com" }, @{ MacAlgorithms = "hmac-sha2-512-etm@openssh.com" }, @{ MacAlgorithms = "hmac-sha2-256" }, @{ MacAlgorithms = "hmac-sha2-512" }
)
foreach ($hAlgo in $aAlgo) {
    $hExtra = $hAlgo.Clone(); $hExtra.Credential = $oCred; $hExtra.KnownHostsPath = Join-Path $sWork "known_hosts_algo"
    Test-Case "algo" "$(@($hAlgo.Values)[0])" { Use-Session $hExtra { param($s) $a = $s.Algorithms; "$($a.Kex) | $($a.HostKey) | $($a.CipherClientToServer) | $($a.MacClientToServer)" } }.GetNewClosure()
}

# ---------------------------------------------------------------- legacy server (port 2222)
$hLegacy = @{ Port = 2222; KnownHostsPath = (Join-Path $sWork "known_hosts_legacy"); Credential = $oCred }
Test-Case "legacy" "Refused without -AllowLegacyAlgorithms" {
    try { Use-Session $hLegacy { }; throw "connected" } catch { Assert ("$_" -match "AllowLegacyAlgorithms") "$_"; "refused with hint" }
}
foreach ($hAlgo in @(
    @{ KexAlgorithms = "diffie-hellman-group1-sha1" }, @{ KexAlgorithms = "diffie-hellman-group14-sha1" }, @{ KexAlgorithms = "diffie-hellman-group-exchange-sha1" },
    @{ Ciphers = "aes128-cbc" }, @{ Ciphers = "aes192-cbc" }, @{ Ciphers = "aes256-cbc" }, @{ MacAlgorithms = "hmac-sha1" })) {
    $hExtra = $hLegacy.Clone(); foreach ($k in $hAlgo.Keys) { $hExtra[$k] = $hAlgo[$k] }; $hExtra.AllowLegacyAlgorithms = $true
    Test-Case "legacy" "$(@($hAlgo.Values)[0])" { Use-Session $hExtra { param($s) $a = $s.Algorithms; "$($a.Kex) | $($a.HostKey) | $($a.CipherClientToServer) | $($a.MacClientToServer) -> $((Invoke-SshCommand $s 'whoami' -OutputOnly) -join '')" } }.GetNewClosure()
}
Test-Case "legacy" "RSA key with ssh-rsa signature" {
    $h = $hLegacy.Clone(); $h.Remove("Credential"); $h.UserName = "pssshtest"; $h.KeyFile = Join-Path $sKeys "rsa2048"; $h.AllowLegacyAlgorithms = $true
    Use-Session $h { param($s) (Invoke-SshCommand $s 'whoami' -OutputOnly) -join '' }
}

# ---------------------------------------------------------------- exec, shell, scp, sftp on one session
$oSession = $null
if (-not $Only -or ($Only | Where-Object { $_ -in "exec", "shell", "scp", "sftp" })) { $oSession = New-SshSession @hCommon -UserName pssshtest -KeyFile (Join-Path $sKeys "ed25519") }

Test-Case "exec" "Output, exit status" {
    $r = Invoke-SshCommand $oSession "echo hello"
    Assert ($r.ExitStatus -eq 0) "exit $($r.ExitStatus)"; Assert (($r.Output -join "").Trim() -eq "hello") "output '$($r.Output)'"
    "exit=$($r.ExitStatus) output=$($r.Output)"
}
Test-Case "exec" "Error output, non-zero exit" {
    $r = Invoke-SshCommand $oSession "dir C:\does-not-exist"
    Assert ($r.ExitStatus -ne 0) "exit 0"; Assert ($r.Error) "no stderr"
    "exit=$($r.ExitStatus) error=$($r.Error -join ' ')"
}
Test-Case "exec" "Standard input" {
    $r = Invoke-SshCommand $oSession "findstr x" -StandardInput "line x1`nline y`nline x2`n"
    Assert ($r.Output -match "(?s)x1.*x2") "output '$($r.Output)'"
    "output=$($r.Output -replace "\r?\n", " | ")"
}
Test-Case "exec" "Large output (about 1.4 MB)" {
    $r = Invoke-SshCommand $oSession "powershell -NoProfile -Command `"1..60000 | % { 'line {0:d8} abcdefghij' -f `$_ }`"" -TimeoutSec 120
    $a = @($r.Output -split "\r?\n" | Where-Object { $_ })
    Assert ($a.Count -eq 60000) "$($a.Count) lines"; Assert ($a[-1] -match "00060000") "last '$($a[-1])'"
    "$($a.Count) lines"
}
Test-Case "exec" "Several commands" {
    $r = @(Invoke-SshCommand $oSession "echo one", "echo two")
    Assert ($r.Count -eq 2) "$($r.Count) results"
    ($r | ForEach-Object { ($_.Output -join "").Trim() }) -join ","
}

Test-Case "shell" "Shell (cmd) command and prompt" {
    $sh = New-SshShell $oSession -Prompt '>\s*$'
    try {
        $a = Invoke-ShellCommand $sh "echo shell-test"
        Assert (($a -join "`n") -match "shell-test") "output '$($a -join '|')'"
        $b = Invoke-ShellCommand $sh "cd"
        "echo -> $($a -join '|') ; cd -> $($b -join '|')"
    } finally { Close-Shell $sh }
}
Test-Case "shell" "Send / Wait with pattern (former cmdlet names, aliases)" {
    $sh = New-SshShell $oSession -Prompt '>\s*$'
    try {
        Send-SshShell $sh "set /p X=Name? "
        $null = Wait-SshShell $sh -Pattern "Name\?" -TimeoutSec 10
        Send-SshShell $sh "Alice"
        $null = Read-SshShell $sh -Expect '>\s*$' -TimeoutSec 10
        $a = Invoke-SshShellCommand $sh "echo %X%"
        Assert (($a -join "") -match "Alice") "output '$($a -join '|')'"
        $a -join "|"
    } finally { Close-SshShell $sh }
}
Test-Case "shell" "Terminal resize (window-change, used by Enter-Shell)" {
    $sh = New-SshShell $oSession -Prompt '>\s*$'
    try {
        & $sh.Transport.Resize $sh.Transport 132 40
        $a = Invoke-ShellCommand $sh "powershell -NoProfile -Command [Console]::WindowWidth" -TimeoutSec 30
        Assert (($a -join "") -match "\b132\b") "output '$($a -join '|')'"
        "width $(($a -join '').Trim())"
    } finally { Close-Shell $sh }
}

$sLocalFile = Join-Path $sWork "random.bin"
$aRandom = New-Object byte[] 3000000; (New-Object Random 42).NextBytes($aRandom); [IO.File]::WriteAllBytes($sLocalFile, $aRandom)
$sHash = (Get-FileHash $sLocalFile).Hash
$sTree = Join-Path $sWork "tree"; New-Item -ItemType Directory "$sTree\sub\deep" -Force | Out-Null
Set-Content "$sTree\a.txt" "file a"; Set-Content "$sTree\sub\b.txt" "file b"; Copy-Item $sLocalFile "$sTree\sub\deep\c.bin"

Test-Case "scp" "Send + receive 3 MB file" {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Send-ScpItem $oSession $sLocalFile "scp_random.bin" -TimeoutSec 120
    $up = $sw.Elapsed.TotalSeconds; $sw.Restart()
    $sBack = Join-Path $sWork "scp_back.bin"
    $null = Receive-ScpItem $oSession "scp_random.bin" $sBack -TimeoutSec 120
    $down = $sw.Elapsed.TotalSeconds
    Assert ((Get-FileHash $sBack).Hash -eq $sHash) "hash differs"
    "up {0:n1}s ({1:n0} KB/s), down {2:n1}s ({3:n0} KB/s)" -f $up, (2930 / $up), $down, (2930 / $down)
}
Test-Case "scp" "Recursive folder with timestamps" {
    Send-ScpItem $oSession $sTree "scp_tree" -Recurse -PreserveTimestamp -TimeoutSec 120
    $sBack = Join-Path $sWork "scp_tree_back"; New-Item -ItemType Directory $sBack | Out-Null
    $aFiles = @(Receive-ScpItem $oSession "scp_tree" $sBack -Recurse -PreserveTimestamp -TimeoutSec 120)
    Assert ($aFiles.Count -eq 3) "$($aFiles.Count) files"
    Assert ((Get-FileHash "$sBack\scp_tree\sub\deep\c.bin").Hash -eq $sHash) "hash differs"
    Assert ((Get-Item "$sBack\scp_tree\a.txt").LastWriteTime.ToString("s") -eq (Get-Item "$sTree\a.txt").LastWriteTime.ToString("s")) "time differs"
    "$($aFiles.Count) files"
}
Test-Case "scp" "Missing remote file reported" {
    try { $null = Receive-ScpItem $oSession "no_such_file.txt" (Join-Path $sWork "x.txt") -ErrorAction Stop; throw "no error" } catch { Assert ("$_" -notmatch "no error") "no error"; "error: $_" }
}

$oSftp = $null
Test-Case "sftp" "Open session" {
    $script:oSftp = New-SftpSession $oSession
    "version $($oSftp.Version), location $($oSftp.Location), extensions $($oSftp.Extensions.Keys -join ',')"
}
if ($oSftp) {
    Test-Case "sftp" "New-SftpDirectory -Force, Set-SftpLocation" {
        $null = New-SftpDirectory $oSftp "sftp_test/a/b" -Force
        Set-SftpLocation $oSftp "sftp_test"
        Assert (Test-SftpPath $oSftp "a/b") "a/b missing"
        Get-SftpLocation $oSftp
    }
    Test-Case "sftp" "Set / Get content (UTF-8)" {
        Set-SftpContent $oSftp "note.txt" "Héllo wörld", "line 2"
        Set-SftpContent $oSftp "note.txt" "appended" -Append
        $s = Get-SftpContent $oSftp "note.txt"
        Assert ($s -eq "Héllo wörld`nline 2`nappended`n") "content '$s'"
        $s -replace "`n", "\n"
    }
    Test-Case "sftp" "Send + receive 3 MB file" {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Send-SftpItem $oSftp $sLocalFile "random.bin"
        $up = $sw.Elapsed.TotalSeconds; $sw.Restart()
        $sBack = Join-Path $sWork "sftp_back.bin"
        Receive-SftpItem $oSftp "random.bin" $sBack
        $down = $sw.Elapsed.TotalSeconds
        Assert ((Get-FileHash $sBack).Hash -eq $sHash) "hash differs"
        "up {0:n1}s ({1:n0} KB/s), down {2:n1}s ({3:n0} KB/s)" -f $up, (2930 / $up), $down, (2930 / $down)
    }
    Test-Case "sftp" "Existing file needs -Force" {
        try { Send-SftpItem $oSftp $sLocalFile "random.bin"; throw "no error" } catch { Assert ("$_" -match "already exists") "$_" }
        Send-SftpItem $oSftp $sLocalFile "random.bin" -Force
        "ok"
    }
    Test-Case "sftp" "Recursive folder send / receive" {
        Send-SftpItem $oSftp $sTree "tree" -Recurse -PreserveTimestamp
        $a = @(Get-SftpChildItem $oSftp "tree" -Recurse -File)
        Assert ($a.Count -eq 3) "$($a.Count) remote files"
        $sBack = Join-Path $sWork "sftp_tree_back"
        Receive-SftpItem $oSftp "tree" $sBack -Recurse
        Assert ((Get-FileHash "$sBack\sub\deep\c.bin").Hash -eq $sHash) "hash differs"
        ($a | ForEach-Object { "$($_.Name)=$($_.Length)" }) -join ","
    }
    Test-Case "sftp" "Get-SftpChildItem, wildcards, Get-SftpItem" {
        $a = @(Get-SftpChildItem $oSftp)
        $b = @(Get-SftpChildItem $oSftp "*.txt")
        $i = Get-SftpItem $oSftp "random.bin"
        Assert ($i.Length -eq 3000000) "length $($i.Length)"; Assert ($b.Count -eq 1) "$($b.Count) txt"
        "$($a.Count) items: $(($a | ForEach-Object Name) -join ','); random.bin $($i.Mode) $($i.LastWriteTime)"
    }
    Test-Case "sftp" "Rename, -Force replace" {
        Rename-SftpItem $oSftp "note.txt" "renamed.txt"
        Assert (-not (Test-SftpPath $oSftp "note.txt")) "old name still there"
        Set-SftpContent $oSftp "other.txt" "x"
        try { Rename-SftpItem $oSftp "other.txt" "renamed.txt"; throw "no error" } catch { Assert ("$_" -match "already exists") "$_" }
        Rename-SftpItem $oSftp "other.txt" "renamed.txt" -Force
        Assert ((Get-SftpContent $oSftp "renamed.txt") -eq "x`n") "content"
        "ok"
    }
    Test-Case "sftp" "Pipeline Get-SftpChildItem | Receive-SftpItem" {
        $sDest = Join-Path $sWork "pipe"; New-Item -ItemType Directory $sDest | Out-Null
        Get-SftpChildItem $oSftp "tree" -Recurse -Filter *.txt | Receive-SftpItem $oSftp -Destination $sDest
        (Get-ChildItem $sDest | ForEach-Object Name) -join ","
    }
    Test-Case "sftp" "Remove-SftpItem -Recurse" {
        try { Remove-SftpItem $oSftp "a"; throw "no error" } catch { Assert ("$_" -match "not empty") "$_" }
        Set-SftpLocation $oSftp ".."
        Remove-SftpItem $oSftp "sftp_test" -Recurse
        Assert (-not (Test-SftpPath $oSftp "sftp_test")) "still there"
        "ok"
    }
    Close-SftpSession $oSftp
}
if ($oSession) {
    Test-Case "exec" "Session still usable after transfers" { (Invoke-SshCommand $oSession "del /q scp_random.bin & rmdir /s /q scp_tree & echo cleaned" -OutputOnly) -join "" }
    Remove-SshSession $oSession
}

$aFail = @($script:aResults | Where-Object { -not $_.Ok })
""
"{0} test(s), {1} failure(s), PowerShell {2}" -f $script:aResults.Count, $aFail.Count, $PSVersionTable.PSVersion
foreach ($o in $aFail) { "FAIL {0} / {1}: {2}" -f $o.Group, $o.Name, $o.Detail }

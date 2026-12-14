<#
    Minimal SSH-1.5 test server (3des, password), to test the SSH-1 client of PSSomeSshThings
    (Test-Ssh1.ps1 starts it). Validated independently with PuTTY: plink -1 works against it.
    Test only: listens on 127.0.0.1. The host key is kept in work\ssh1_hostkey_<bits>.xml.

    - exec: runs the command with cmd.exe /c (stdin / stdout / stderr / exit code relayed);
    - shell: emulates a switch CLI (prompt "sw1>", enable / secret -> "sw1#", show version with
      --More-- pager, show clock, exit).
#>
Param(
    [int]$Port = 2223,
    [string]$UserName = "tester",
    [string]$Password = "test1pass",
    [string]$ModulePath = (Join-Path $PSScriptRoot "..\PSSomeSshThings.psd1"),
    [int]$MaxConnections = 1000,
    [int]$HostKeyBits = 1024,
    [int]$ServerKeyBits = 768,
    [string]$Version = "SSH-1.5-PSTestSsh1Server"
)
$ErrorActionPreference = "Stop"
Import-Module $ModulePath -Force
$sWorkFolder = Join-Path $PSScriptRoot "work"
$null = New-Item -ItemType Directory $sWorkFolder -Force
$sKeyFile = Join-Path $sWorkFolder "ssh1_hostkey_$HostKeyBits.xml"

& (Get-Module PSSomeSshThings) {
    Param($Port, $UserName, $Password, $MaxConnections, $HostKeyBits, $ServerKeyBits, $sKeyFile, $Version)

    function Get-TestRsaKey([int]$Bits, [string]$File) {
        $oRsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider $Bits
        if ($File -and (Test-Path $File)) { $oRsa.FromXmlString([IO.File]::ReadAllText($File)) }
        elseif ($File) { [IO.File]::WriteAllText($File, $oRsa.ToXmlString($true)) }
        $p = $oRsa.ExportParameters($true)
        return @{ E = (ConvertTo-CryptoBigInteger $p.Exponent); N = (ConvertTo-CryptoBigInteger $p.Modulus); D = (ConvertTo-CryptoBigInteger $p.D) }
    }
    function Unprotect-TestRsa($Key, [System.Numerics.BigInteger]$Value) {
        $iSize = [int][Math]::Floor(((Get-CryptoBitLength $Key.N) + 7) / 8)
        $aBlock = ConvertFrom-CryptoBigInteger ([System.Numerics.BigInteger]::ModPow($Value, $Key.D, $Key.N)) $iSize
        if ($aBlock[0] -ne 0 -or $aBlock[1] -ne 2) { throw "Bad PKCS#1 block" }
        $i = 2; while ($aBlock[$i] -ne 0) { $i++ }
        return ,(Get-CryptoSubBytes $aBlock ($i + 1) ($iSize - $i - 1))
    }
    function Send-Data($S, [int]$Type, [byte[]]$Data) {
        $w = New-SshWriter $Type; Write-SshString $w $Data; Send-Ssh1Packet $S $w.ToArray()
    }
    function Send-Text($S, [string]$Text) { Send-Data $S 17 ([Text.Encoding]::UTF8.GetBytes($Text)) }
    function Close-WithStatus($S, [int]$Code) {
        $w = New-SshWriter 20; Write-SshUInt32 $w $Code; Send-Ssh1Packet $S $w.ToArray()
        $oWatch = [Diagnostics.Stopwatch]::StartNew()
        while ($oWatch.ElapsedMilliseconds -lt 3000) {
            if (Wait-SshData $S 100) { $m = Receive-Ssh1Message $S; if ($m[0] -eq 33) { Write-Host "  exit confirmed"; break } }
        }
    }

    function Invoke-TestExec($S, [string]$Command) {
        Write-Host "  exec: $Command"
        $oInfo = New-Object System.Diagnostics.ProcessStartInfo "cmd.exe", "/d /s /c `"$Command`""
        $oInfo.UseShellExecute = $false; $oInfo.RedirectStandardInput = $true; $oInfo.RedirectStandardOutput = $true; $oInfo.RedirectStandardError = $true
        $oInfo.WorkingDirectory = $env:TEMP
        $oProcess = [System.Diagnostics.Process]::Start($oInfo)
        $sOut = $oProcess.StandardOutput.BaseStream; $sErr = $oProcess.StandardError.BaseStream
        $aOut = New-Object byte[] 16384; $aErr = New-Object byte[] 16384
        $tOut = $sOut.ReadAsync($aOut, 0, $aOut.Length); $tErr = $sErr.ReadAsync($aErr, 0, $aErr.Length)
        while ($true) {
            $bWork = $false
            if ($null -ne $tOut -and $tOut.IsCompleted) {
                $n = $tOut.Result; $bWork = $true
                if ($n -gt 0) { Send-Data $S 17 (Get-CryptoSubBytes $aOut 0 $n); $tOut = $sOut.ReadAsync($aOut, 0, $aOut.Length) } else { $tOut = $null }
            }
            if ($null -ne $tErr -and $tErr.IsCompleted) {
                $n = $tErr.Result; $bWork = $true
                if ($n -gt 0) { Send-Data $S 18 (Get-CryptoSubBytes $aErr 0 $n); $tErr = $sErr.ReadAsync($aErr, 0, $aErr.Length) } else { $tErr = $null }
            }
            if ($S.Connected -and (Wait-SshData $S 0)) {
                $bWork = $true
                $m = Receive-Ssh1Message $S
                switch ([int]$m[0]) {
                    16 { $d = Read-SshBytes (New-SshReader $m 1); try { $oProcess.StandardInput.BaseStream.Write($d, 0, $d.Length); $oProcess.StandardInput.BaseStream.Flush() } catch {} }
                    19 { try { $oProcess.StandardInput.Close() } catch {} }
                    1 { Write-Host "  client disconnected"; try { $oProcess.Kill() } catch {}; return }
                    default { Write-Host "  message $($m[0]) ignored" }
                }
            }
            if ($null -eq $tOut -and $null -eq $tErr -and $oProcess.HasExited) { break }
            if (-not $bWork) { Start-Sleep -Milliseconds 2 }
        }
        Write-Host "  exit code $($oProcess.ExitCode)"
        Close-WithStatus $S $oProcess.ExitCode
    }

    function Invoke-TestShell($S, [bool]$Echo) {
        Write-Host "  shell (echo $Echo)"
        $sPrompt = "sw1>"
        Send-Text $S "`r`nPSTest switch, SSH-1 test server`r`n`r`n$sPrompt"
        $oLine = New-Object System.Text.StringBuilder
        $sMode = "cli"; $aPending = @()
        while ($S.Connected) {
            if (-not (Wait-SshData $S 200)) { continue }
            $m = Receive-Ssh1Message $S
            if ($m[0] -eq 19) { Close-WithStatus $S 0; return }
            if ($m[0] -eq 1) { return }
            if ($m[0] -eq 11) { continue }
            if ($m[0] -ne 16) { Write-Host "  message $($m[0]) ignored"; continue }
            $sText = [Text.Encoding]::UTF8.GetString((Read-SshBytes (New-SshReader $m 1)))
            foreach ($c in $sText.ToCharArray()) {
                if ($sMode -eq "more") {
                    # --More-- pager: any key shows the next page
                    Send-Text $S ("`b" * 8 + " " * 8 + "`b" * 8)
                    $aPage = @($aPending | Select-Object -First 20); $aPending = @($aPending | Select-Object -Skip 20)
                    Send-Text $S (($aPage -join "`r`n") + "`r`n")
                    if ($aPending.Count -gt 0) { Send-Text $S " --More-- " } else { $sMode = "cli"; Send-Text $S $sPrompt }
                    continue
                }
                if ($c -eq "`n") { continue }
                if ($c -ne "`r") {
                    $null = $oLine.Append($c)
                    if ($Echo -and $sMode -ne "secret") { Send-Text $S ([string]$c) }
                    continue
                }
                Send-Text $S "`r`n"
                $sCmd = $oLine.ToString().Trim(); $oLine.Length = 0
                Write-Host "  shell line: $(if ($sMode -eq 'secret') { '***' } else { $sCmd })"
                if ($sMode -eq "secret") {
                    $sMode = "cli"
                    if ($sCmd -eq "secret") { $sPrompt = "sw1#" } else { Send-Text $S "% Access denied`r`n" }
                    Send-Text $S $sPrompt; continue
                }
                switch -Regex ($sCmd) {
                    '^$' { Send-Text $S $sPrompt }
                    '^en(able)?$' { $sMode = "secret"; Send-Text $S "Password: " }
                    '^sh(ow)? clock$' { Send-Text $S "*10:00:00.000 UTC Mon Dec 14 2026`r`n$sPrompt" }
                    '^sh(ow)? ver(sion)?$' {
                        $aLines = @(1..45 | ForEach-Object { "version line $_" })
                        Send-Text $S (((@($aLines | Select-Object -First 20)) -join "`r`n") + "`r`n --More-- ")
                        $aPending = @($aLines | Select-Object -Skip 20); $sMode = "more"
                    }
                    '^(exit|logout|quit)$' { Close-WithStatus $S 0; return }
                    default { Send-Text $S "% Invalid input detected at '^' marker.`r`n$sPrompt" }
                }
            }
        }
    }

    $oHostKey = Get-TestRsaKey $HostKeyBits $sKeyFile
    $oListener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, $Port)
    $oListener.Start()
    Write-Host "SSH-1 test server on 127.0.0.1:$Port ($Version), user $UserName"
    for ($iConnection = 0; $iConnection -lt $MaxConnections; $iConnection++) {
        $oTcp = $oListener.AcceptTcpClient()
        Write-Host "Connection $iConnection from $($oTcp.Client.RemoteEndPoint)"
        $S = New-SshSessionState -ComputerName "client" -Port 0 -Options (New-SshOptions)
        $S.Tcp = $oTcp; $S.Socket = $oTcp.Client; $S.Stream = $oTcp.GetStream(); $S.Connected = $true; $S.ProtocolVersion = 1
        $oTcp.ReceiveTimeout = 30000
        try {
            $aVersion = [Text.Encoding]::ASCII.GetBytes("$Version`n")
            $S.Stream.Write($aVersion, 0, $aVersion.Length)
            if ($Version -notmatch '^SSH-1\.') { Start-Sleep -Milliseconds 500; continue }
            $oLine = New-Object System.Text.StringBuilder
            while ($true) { $b = (Read-SshStreamBytes $S 1)[0]; if ($b -eq 10) { break }; if ($b -ne 13) { $null = $oLine.Append([char]$b) } }
            Write-Host "  client version: $oLine"
            $oServerKey = Get-TestRsaKey $ServerKeyBits $null
            $aCookie = Get-CryptoRandomBytes 8
            $w = New-SshWriter 2
            Write-SshRaw $w $aCookie
            Write-SshUInt32 $w (Get-CryptoBitLength $oServerKey.N); Write-Ssh1Mpint $w $oServerKey.E; Write-Ssh1Mpint $w $oServerKey.N
            Write-SshUInt32 $w (Get-CryptoBitLength $oHostKey.N); Write-Ssh1Mpint $w $oHostKey.E; Write-Ssh1Mpint $w $oHostKey.N
            Write-SshUInt32 $w 0
            Write-SshUInt32 $w ((1 -shl 3) -bor (1 -shl 6))
            Write-SshUInt32 $w (1 -shl 3)
            Send-Ssh1Packet $S $w.ToArray()
            $m = Receive-Ssh1Message $S
            if ($m[0] -ne 3) { throw "SESSION_KEY expected, got $($m[0])" }
            $r = New-SshReader $m 1
            $iCipher = (Read-SshBytes $r 1)[0]
            $aEcho = Read-SshBytes $r 8
            if (-not (Test-CryptoBytesEqual $aEcho $aCookie)) { throw "Cookie mismatch" }
            if ($iCipher -ne 3) { throw "Cipher $iCipher chosen, only 3des implemented" }
            $oValue = Read-Ssh1Mpint $r
            $aOrder = if ($oServerKey.N -lt $oHostKey.N) { @($oHostKey, $oServerKey) } else { @($oServerKey, $oHostKey) }
            foreach ($k in $aOrder) { $oValue = ConvertTo-CryptoBigInteger (Unprotect-TestRsa $k $oValue) }
            $aSessionKey = ConvertFrom-CryptoBigInteger $oValue 32
            $aSessionId = Get-CryptoHash MD5 (Join-CryptoBytes (ConvertFrom-CryptoBigInteger $oHostKey.N) (ConvertFrom-CryptoBigInteger $oServerKey.N) $aCookie)
            for ($i = 0; $i -lt 16; $i++) { $aSessionKey[$i] = $aSessionKey[$i] -bxor $aSessionId[$i] }
            $S.SendCipher = New-Ssh1Cipher -SessionKey $aSessionKey -Encrypt $true
            $S.ReceiveCipher = New-Ssh1Cipher -SessionKey $aSessionKey -Encrypt $false
            Send-Ssh1Packet $S ([byte[]]@(14))
            Write-Host "  encryption on"
            # Authentication
            $m = Receive-Ssh1Message $S
            if ($m[0] -ne 4) { throw "USER expected, got $($m[0])" }
            $sUser = Read-SshText (New-SshReader $m 1)
            Send-Ssh1Packet $S ([byte[]]@(15))
            $bAuth = $false
            for ($iTry = 0; $iTry -lt 3 -and -not $bAuth; $iTry++) {
                $m = Receive-Ssh1Message $S
                if ($m[0] -eq 1) { throw "Client disconnected during authentication" }
                if ($m[0] -eq 9 -and $sUser -eq $UserName -and (Read-SshText (New-SshReader $m 1)) -eq $Password) { $bAuth = $true; Send-Ssh1Packet $S ([byte[]]@(14)) }
                else { Write-Host "  auth message $($m[0]) refused"; Send-Ssh1Packet $S ([byte[]]@(15)) }
            }
            if (-not $bAuth) { throw "Authentication failed for $sUser" }
            Write-Host "  authenticated as $sUser"
            # Preparatory phase
            $bPty = $false
            while ($true) {
                $m = Receive-Ssh1Message $S
                switch ([int]$m[0]) {
                    10 {
                        $r = New-SshReader $m 1
                        $sTerm = Read-SshText $r; $iRows = Read-SshUInt32 $r; $iCols = Read-SshUInt32 $r
                        Write-Host "  pty $sTerm ${iCols}x$iRows"
                        $bPty = $true; Send-Ssh1Packet $S ([byte[]]@(14))
                    }
                    11 { }
                    12 { Invoke-TestShell $S $bPty; break }
                    13 { Invoke-TestExec $S (Read-SshText (New-SshReader $m 1)); break }
                    1 { Write-Host "  client disconnected"; break }
                    default { Write-Host "  preparatory message $($m[0]) refused"; Send-Ssh1Packet $S ([byte[]]@(15)) }
                }
                if ($m[0] -in 1, 12, 13) { break }
            }
        } catch {
            Write-Host "  ERROR: $_" -ForegroundColor Red
        } finally {
            Close-SshTransport $S
        }
    }
    $oListener.Stop()
} $Port $UserName $Password $MaxConnections $HostKeyBits $ServerKeyBits $sKeyFile $Version

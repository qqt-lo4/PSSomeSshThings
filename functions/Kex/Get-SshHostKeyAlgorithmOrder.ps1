function Get-SshHostKeyAlgorithmOrder {
    <#
    .SYNOPSIS
        Orders the host key algorithms offered to the server (internal).

    .DESCRIPTION
        As OpenSSH does, the algorithms of the key types already recorded in known_hosts for this
        host come first, so a known server is not asked for another key type.

    .PARAMETER Session
        SSH session.

    .OUTPUTS
        System.String[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    $aAlgorithms = @($Session.Options.HostKeyAlgorithms)
    $aKnownTypes = @()
    if ($Session.Options.HostKeyPolicy -ne "None" -and $Session.Options.KnownHostsPath) {
        $aKnownTypes = @(Get-SshKnownHostEntry -Path $Session.Options.KnownHostsPath -HostName $Session.ComputerName -Port $Session.Port | ForEach-Object { $_.KeyType } | Select-Object -Unique)
    }
    if ($aKnownTypes.Count -eq 0) { return ,$aAlgorithms }
    $aFirst = @($aAlgorithms | Where-Object { $aKnownTypes -contains $script:SshHostKeyAlgorithms[$_].KeyType })
    $aRest = @($aAlgorithms | Where-Object { $aFirst -notcontains $_ })
    return ,([string[]]($aFirst + $aRest))
}

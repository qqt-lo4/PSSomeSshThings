function Select-SshAlgorithm {
    <#
    .SYNOPSIS
        Picks the first client algorithm that the server also supports (RFC 4253 section 7.1) (internal).

    .PARAMETER Client
        Client list, in order of preference.

    .PARAMETER Server
        Server list.

    .PARAMETER Kind
        Algorithm category, for the error message.

    .PARAMETER ServerName
        Server name, for the error message.

    .OUTPUTS
        System.String

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param([string[]]$Client, [string[]]$Server, [string]$Kind, [string]$ServerName)
    foreach ($sName in $Client) { if ($Server -contains $sName) { return $sName } }
    $sHint = ""
    $aLegacy = @($Server | Where-Object { $_ -in @("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "ssh-rsa", "aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc", "hmac-sha1", "hmac-sha1-etm@openssh.com") })
    if ($aLegacy.Count -gt 0) { $sHint = " The server offers old algorithms: add -AllowLegacyAlgorithms if this equipment cannot be updated." }
    throw "No common $Kind algorithm with $ServerName. Client: $($Client -join ', '). Server: $($Server -join ', ').$sHint"
}

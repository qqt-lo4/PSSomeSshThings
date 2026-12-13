function Close-SshCryptoState {
    <#
    .SYNOPSIS
        Disposes the cipher and MAC objects of one direction of a session (internal).

    .PARAMETER Session
        SSH session.

    .PARAMETER Direction
        Send or Receive.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [string]$Direction)
    $oCipher = $Session."${Direction}Cipher"
    if ($null -ne $oCipher) {
        try { $oCipher.Transform.Dispose(); $oCipher.Provider.Dispose() } catch {}
    }
    $oMac = $Session."${Direction}Mac"
    if ($null -ne $oMac) { try { $oMac.Hmac.Dispose() } catch {} }
}

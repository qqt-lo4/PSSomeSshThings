function Receive-SshKexPacket {
    <#
    .SYNOPSIS
        Receives the next key exchange message (internal).

    .DESCRIPTION
        IGNORE and DEBUG messages are skipped, except during the first key exchange in strict mode
        where any unexpected message ends the connection (Terrapin protection). DISCONNECT is
        reported.

    .PARAMETER Session
        SSH session.

    .PARAMETER Expected
        Expected message numbers.

    .OUTPUTS
        System.Byte[]

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, [int[]]$Expected)
    while ($true) {
        $aPayload = Receive-SshPacket $Session
        $iType = [int]$aPayload[0]
        if ($Expected -contains $iType) { return ,$aPayload }
        if ($iType -eq 1) { throw (Get-SshDisconnectMessage $Session $aPayload) }
        if ($Session.StrictKex -and $Session.KexCount -eq 0) {
            throw "Unexpected message $iType during the strict key exchange with $($Session.ComputerName)."
        }
        if ($iType -in 2, 3, 4) { continue }
        if ($Session.KexCount -gt 0 -and $iType -ge 50) {
            # Re-key in progress: messages of the other layers are kept for later
            $Session.PendingMessages.Enqueue($aPayload)
            continue
        }
        throw "Unexpected message $iType during the key exchange with $($Session.ComputerName) (expected $($Expected -join ', '))."
    }
}

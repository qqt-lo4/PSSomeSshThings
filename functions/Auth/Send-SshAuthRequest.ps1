function Send-SshAuthRequest {
    <#
    .SYNOPSIS
        Sends an authentication request and reads the outcome (internal).

    .DESCRIPTION
        Banners (USERAUTH_BANNER) are recorded on the way. Returns Success, or the methods the server
        still accepts and the partial success flag. Method specific replies (message 60) are
        returned in Reply for the caller.

    .PARAMETER Session
        SSH session.

    .PARAMETER Writer
        Request (New-SshAuthRequest + method fields), or $null to only read the next reply.

    .OUTPUTS
        PSCustomObject: Success, Methods, Partial, Reply.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session, $Writer)
    if ($null -ne $Writer) { Send-SshPacket $Session $Writer.ToArray() }
    while ($true) {
        $aReply = Receive-SshMessage $Session
        switch ([int]$aReply[0]) {
            52 {
                $Session.Authenticated = $true
                return [pscustomobject]@{ Success = $true; Methods = @(); Partial = $false; Reply = $null }
            }
            51 {
                $oReader = New-SshReader $aReply 1
                $aMethods = Read-SshNameList $oReader
                $bPartial = Read-SshBoolean $oReader
                return [pscustomobject]@{ Success = $false; Methods = $aMethods; Partial = $bPartial; Reply = $null }
            }
            53 {
                $oReader = New-SshReader $aReply 1
                $sBanner = Read-SshText $oReader
                $Session.Banner += $sBanner
                Write-Verbose "Server banner: $sBanner"
                continue
            }
            60 { return [pscustomobject]@{ Success = $false; Methods = @(); Partial = $false; Reply = $aReply } }
            default { throw "Unexpected message $($aReply[0]) during authentication." }
        }
    }
}

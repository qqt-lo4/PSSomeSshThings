function Assert-SshSession {
    <#
    .SYNOPSIS
        Checks that an object is a connected SSH session (internal).

    .PARAMETER Session
        Object to check.

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    Param($Session)
    if ($null -eq $Session -or $Session.PSObject.TypeNames -notcontains "PSSomeSshThings.Session") { throw "An SSH session made by New-SshSession is expected." }
    if (-not $Session.Connected) { throw "The SSH session to $($Session.ComputerName) is closed." }
}

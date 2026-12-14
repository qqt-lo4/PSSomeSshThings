@{
    # Module manifest for PSSomeSshThings

    # Script module associated with this manifest
    RootModule        = 'PSSomeSshThings.psm1'

    # Version number of this module
    ModuleVersion     = '1.2.0'

    # ID used to uniquely identify this module
    GUID              = 'e679127b-a790-43a7-ab19-1c6fd2a8b676'

    # Author of this module
    Author            = 'Loïc Ade'

    # Description of the functionality provided by this module
    Description       = 'SSH-2 client in PowerShell without third-party DLL: commands, interactive shell, SCP, SFTP, public key / password / keyboard-interactive authentication, known_hosts; SSH-1 for old equipment (-AllowSsh1).'

    # Minimum version of PowerShell required by this module
    PowerShellVersion = '5.1'

    # Modules that must be imported before this module
    RequiredModules   = @()

    # Functions to export from this module
    FunctionsToExport = '*'

    # Cmdlets to export from this module
    CmdletsToExport   = @()

    # Variables to export from this module
    VariablesToExport  = @()

    # Aliases to export from this module
    AliasesToExport    = @('Invoke-SshShellCommand', 'Send-SshShell', 'Read-SshShell', 'Wait-SshShell', 'Close-SshShell')

    # Private data to pass to the module specified in RootModule
    PrivateData       = @{
        PSData = @{
            Tags       = @('SSH', 'SFTP', 'SCP', 'OpenSSH', 'Network')
            ProjectUri = ''
        }
    }
}

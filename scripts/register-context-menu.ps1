[CmdletBinding()]
param([switch] $Unregister)

$ErrorActionPreference = 'Stop'
$launcher = 'C:\Program Files\NAL\nal-tray.exe'
$verbs = @(
    @{ Class = '*'; Id = 'NAL.Inspect'; Label = 'NAL - Inspect and request approval'; Mode = '--gui-inspect'; Path = '%1' },
    @{ Class = 'exefile'; Id = 'NAL.Elevate'; Label = 'NAL - Request elevated execution'; Mode = '--gui-elevate'; Path = '%1' },
    @{ Class = 'exefile'; Id = 'NAL.Drop'; Label = 'NAL - Run with reduced rights'; Mode = '--gui-drop'; Path = '%1' },
    @{ Class = 'Directory'; Id = 'NAL.RequestFolder'; Label = 'NAL - Request folder permissions'; Mode = '--gui-request-acl'; Path = '%1.' },
    @{ Class = 'Directory\Background'; Id = 'NAL.RequestFolder'; Label = 'NAL - Request folder permissions'; Mode = '--gui-request-acl'; Path = '%V.' }
)

if (-not $Unregister) {
    $file = Get-Item -LiteralPath $launcher
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Install nal-tray.exe at the fixed NAL installation path first.'
    }
}

foreach ($verb in $verbs) {
    # The registry provider treats * as a wildcard in some write commands.
    # Use the concrete 64-bit HKLM view for the literal class name.
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $keyName = "SOFTWARE\Classes\$($verb.Class)\shell\$($verb.Id)"
        if ($Unregister) {
            $hklm.DeleteSubKeyTree($keyName, $false)
            continue
        }
        $key = $hklm.CreateSubKey($keyName)
        try {
            $key.SetValue('', $verb.Label)
            $key.SetValue('Icon', $launcher)
            $key.SetValue('MultiSelectModel', 'Single')
            $command = $key.CreateSubKey('command')
            try {
                $command.SetValue('', ('"{0}" {1} "{2}"' -f $launcher, $verb.Mode, $verb.Path))
            } finally {
                $command.Dispose()
            }
        } finally {
            $key.Dispose()
        }
    } finally {
        $hklm.Dispose()
    }
}

$appIdKey = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\AppUserModelId\NAL.UserUI'
if ($Unregister) {
    if (Test-Path -LiteralPath $appIdKey) {
        Remove-Item -LiteralPath $appIdKey -Recurse
    }
} else {
    New-Item -Path $appIdKey -Force | Out-Null
    New-ItemProperty -LiteralPath $appIdKey -Name DisplayName -Value 'NAL' -PropertyType String -Force | Out-Null
    New-ItemProperty -LiteralPath $appIdKey -Name IconUri -Value $launcher -PropertyType String -Force | Out-Null
}

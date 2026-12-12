[CmdletBinding()]
param()

& (Join-Path $PSScriptRoot 'register-context-menu.ps1') -Unregister

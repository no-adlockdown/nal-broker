[CmdletBinding()]
param([switch] $Unregister)

$ErrorActionPreference = 'Stop'
if ($Unregister) {
    $task = Get-ScheduledTask -TaskPath '\NAL\' -TaskName 'BootHealthGuard' -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -InputObject $task -Confirm:$false
    }
    return
}

$broker = 'C:\Program Files\NAL\nal-broker.exe'
if (-not (Test-Path -LiteralPath $broker -PathType Leaf)) {
    throw 'Install nal-broker.exe at the fixed NAL installation path first.'
}

$command = $broker
$arguments = '--boot-health-guard'
$recover = 'C:\Program Files\NAL\nal-recover.exe'
if (Test-Path -LiteralPath $recover -PathType Leaf) {
    $command = $recover
    $arguments = '--health-check --state "C:\ProgramData\NAL\state"'
}

# Task Scheduler XML supports both startup and indefinite 15-minute repetition.
$start = (Get-Date).AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:sszzz')
$xml = @"
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <TimeTrigger><Repetition><Interval>PT15M</Interval></Repetition><StartBoundary>$start</StartBoundary><Enabled>true</Enabled></TimeTrigger>
  </Triggers>
  <Principals><Principal id="NAL"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="NAL"><Exec><Command>$command</Command><Arguments>$arguments</Arguments><WorkingDirectory>C:\Program Files\NAL</WorkingDirectory></Exec></Actions>
</Task>
"@
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
try {
    $null = $scheduler.GetFolder('\NAL')
} catch [System.Runtime.InteropServices.COMException] {
    $null = $scheduler.GetFolder('\').CreateFolder('NAL')
}
Register-ScheduledTask -TaskPath '\NAL\' -TaskName 'BootHealthGuard' -Xml $xml -Force | Out-Null

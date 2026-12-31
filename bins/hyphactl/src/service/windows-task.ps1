$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new()
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
$name = $request.taskName

function Read-Task {
    try { return $folder.GetTask($name) } catch {
        $errorDetail = $_.Exception
        while ($null -ne $errorDetail) {
            if ($errorDetail.HResult -eq -2147024894) { return $null }
            $errorDetail = $errorDetail.InnerException
        }
        throw
    }
}

function Instance-Ids($task) {
    if ($null -ne $task) {
        $instances = $task.GetInstances(0)
        $ids = for ($i = 1; $i -le $instances.Count; $i++) { $instances.Item($i).InstanceGuid }
        $ids | Sort-Object
    }
}

function Describe($task) {
    if ($null -eq $task) { return $null }
    $definition = $task.Definition
    if ($definition.Actions.Count -ne 1 -or $definition.Actions.Item(1).Type -ne 0) { throw 'Hypha task does not have one executable action' }
    if ($definition.Principal.LogonType -ne 5 -or $definition.Principal.UserId -notin @('SYSTEM', 'NT AUTHORITY\SYSTEM', 'S-1-5-18')) { throw 'Hypha task does not use the SYSTEM service account' }
    $action = $definition.Actions.Item(1)
    return @{
        xml = $task.Xml; security = $task.GetSecurityDescriptor(7); enabled = $task.Enabled
        instances = @(Instance-Ids $task); executable = $action.Path; arguments = $action.Arguments
    }
}

function Stop-Task($task) {
    if ($null -eq $task -or $task.GetInstances(0).Count -eq 0) { return }
    $task.Stop(0)
    for ($i = 0; $task.GetInstances(0).Count -gt 0; $i++) {
        if ($i -ge 50) { throw 'Previous task instance did not stop' }
        Start-Sleep -Milliseconds 100
    }
}

function Restore-Task($old, $current) {
    Stop-Task $current
    if ($null -eq $old) {
        if ($null -ne $current) { $folder.DeleteTask($name, 0) }
        return
    }
    $restored = $current
    if ($null -eq $current -or $current.Xml -cne $old.xml -or $current.GetSecurityDescriptor(7) -cne $old.security) {
        # TASK_CREATE_OR_UPDATE | TASK_IGNORE_REGISTRATION_TRIGGERS | TASK_DONT_ADD_PRINCIPAL_ACE
        $restored = $folder.RegisterTask($name, $old.xml, 54, 'SYSTEM', $null, 5, $old.security)
    }
    if ($old.instances.Count -gt 0) {
        if (!$restored.Enabled) { $restored.Enabled = $true }
        $null = $restored.Run($null)
    }
    if ($restored.Enabled -ne $old.enabled) { $restored.Enabled = $old.enabled }
}

$previous = Read-Task
$before = Describe $previous
if ($request.operation -eq 'stop_for_update') {
    if ($null -eq $previous) { throw 'Hypha task disappeared before update' }
    $executable = [IO.Path]::GetFullPath($before.executable)
    $processes = @()
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $processes = @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($executable)) -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -eq $executable })
        foreach ($process in $processes) { $null = $process.Handle }
    }
    Stop-Task $previous
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    foreach ($process in $processes) {
        while (!$process.HasExited) {
            if ([DateTime]::UtcNow -ge $deadline) { throw 'Previous hyphad process still holds the executable' }
            Start-Sleep -Milliseconds 100
        }
    }
    exit 0
}
if ($request.operation -eq 'resume_after_update_failure') {
    if ($null -eq $previous) { throw 'Hypha task disappeared during update' }
    if ($previous.GetInstances(0).Count -eq 0) { $null = $previous.Run($null) }
    exit 0
}
if ($request.operation -eq 'observe') {
    if ($null -eq $before) {
        [Console]::Out.WriteLine('null')
    } else {
        [Console]::Out.WriteLine((ConvertTo-Json -InputObject $before -Compress -Depth 5))
    }
    exit 0
}
$expected = $request.expected
if (($null -eq $before) -ne ($null -eq $expected) -or
    ($null -ne $before -and ($before.xml -cne $expected.xml -or $before.security -cne $expected.security -or
        $before.enabled -ne $expected.enabled -or ($before.instances -join ',') -ne ($expected.instances -join ',')))) {
    throw 'Windows task changed before service operation'
}
if ($request.operation -in @('start', 'stop', 'restart')) {
    if ($null -eq $previous) { throw 'Hypha task is not installed' }
    if ($request.operation -ne 'stop' -and !$previous.Enabled) { throw 'Hypha task is disabled' }
    if ($request.operation -ne 'start') { Stop-Task $previous }
    if ($request.operation -ne 'stop' -and $previous.GetInstances(0).Count -eq 0) { $null = $previous.Run($null) }
    exit 0
}
if ($request.operation -eq 'restore') {
    Restore-Task $request.old $previous
    exit 0
}
if ($request.operation -ne 'replace') { throw 'Unexpected task operation' }

$task = $scheduler.NewTask(0)
$task.RegistrationInfo.Description = $request.marker
$task.Principal.UserId = 'SYSTEM'
$task.Principal.LogonType = 5
$task.Principal.RunLevel = 1
$task.Settings.ExecutionTimeLimit = 'PT0S'
$task.Settings.RestartCount = 999
$task.Settings.RestartInterval = 'PT1M'
$task.Settings.DisallowStartIfOnBatteries = $false
$task.Settings.StopIfGoingOnBatteries = $false
$null = $task.Triggers.Create(8)
$exec = $task.Actions.Create(0)
$exec.Path = $request.executable
$exec.Arguments = $request.arguments
$replacement = $null
try {
    # Register before stopping the original task. A failed COM call can still
    # have changed the registration, so inspect it in the catch handler too.
    $flags = if ($null -eq $previous) { 34 } else { 36 }
    $replacement = $folder.RegisterTaskDefinition($name, $task, $flags, 'SYSTEM', $null, 5, $null)
    Stop-Task $replacement
    $null = $replacement.Run($null)
} catch {
    $failure = $_
    try {
        $observed = Read-Task
        $state = Describe $observed
        if ($null -ne $observed -and $observed.Definition.RegistrationInfo.Description -ceq $request.marker -and
            $state.executable -ceq $request.executable -and $state.arguments -ceq $request.arguments) {
            # Preserve standalone install rollback. Desktop activation treats
            # this new instance as unverified until it restores node.toml and
            # restarts the original definition with that configuration.
            Restore-Task $before $observed
            $restored = Describe (Read-Task)
            if (($null -eq $restored) -ne ($null -eq $before) -or
                ($null -ne $before -and ($restored.xml -cne $before.xml -or $restored.security -cne $before.security -or
                    $restored.enabled -ne $before.enabled -or ($restored.instances.Count -gt 0) -ne ($before.instances.Count -gt 0)))) {
                throw 'COM restoration did not verify the prior task definition and running state'
            }
            'COM restored the original task and running state'
        } elseif (($null -eq $before -and $null -eq $state) -or ($null -ne $before -and $null -ne $state -and
            $before.xml -ceq $state.xml -and $before.security -ceq $state.security -and $before.enabled -eq $state.enabled -and
            ($before.instances -join ',') -eq ($state.instances -join ','))) {
            'COM verified that registration was unchanged'
        } else {
            'COM could not determine the replacement outcome'
        }
    } catch { "COM restoration failed: $_" }
    throw $failure
}

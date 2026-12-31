param([string]$Impl = "$PSScriptRoot/../src/service/windows-task.ps1")
$ErrorActionPreference = 'Stop'
$source = [IO.File]::ReadAllText((Resolve-Path $Impl).Path)
$source = $source.Replace('$request = [Console]::In.ReadToEnd() | ConvertFrom-Json', '$request = $script:Request')
# Capture the observer's console output through the test pipeline.
$source = $source.Replace("[Console]::Out.WriteLine('null')", "Write-Output 'null'")
$source = $source.Replace('[Console]::Out.WriteLine((ConvertTo-Json -InputObject $before -Compress -Depth 5))', 'Write-Output (ConvertTo-Json -InputObject $before -Compress -Depth 5)')
$source = $source -replace '(?m)^    exit 0$', '    return'
$production = [scriptblock]::Create($source)

function Assert($condition, $message) {
    if (!$condition) { throw $message }
}

function Make-Task($description, $executable, $arguments, $xml, $security, $running) {
    $actions = [pscustomobject]@{ Count = 1; First = [pscustomobject]@{ Type = 0; Path = $executable; Arguments = $arguments } }
    $actions | Add-Member ScriptMethod Item { param($number) return $this.First }
    $definition = [pscustomobject]@{
        Actions = $actions; Principal = [pscustomobject]@{ UserId = 'SYSTEM'; LogonType = 5 }
        RegistrationInfo = [pscustomobject]@{ Description = $description }
    }
    $task = [pscustomobject]@{ Xml = $xml; Enabled = $true; Running = $running; Definition = $definition; Security = $security; Identity = 'original identity' }
    $task | Add-Member ScriptMethod GetSecurityDescriptor { param($flags) return $this.Security }
    $task | Add-Member ScriptMethod GetInstances {
        param($flags)
        $instances = [pscustomobject]@{ Count = [int]($null -ne $this.Running); Id = $this.Running }
        $instances | Add-Member ScriptMethod Item { param($number) return [pscustomobject]@{ InstanceGuid = $this.Id } }
        return $instances
    }
    $task | Add-Member ScriptMethod Stop {
        param($flags)
        $script:Stops++
        $this.Running = $null
        $this.Identity = $null
    }
    $task | Add-Member ScriptMethod Run {
        param($data)
        if ($this.Xml -eq 'candidate XML' -and $script:Failure -in @('start', 'restore')) { throw 'candidate start failed' }
        $this.Running = [guid]::NewGuid().ToString()
        $this.Identity = $script:PublishedIdentity
    }
    return $task
}

$folder = [pscustomobject]@{}
$folder | Add-Member ScriptMethod GetTask {
    param($name)
    Assert ($name -ceq 'HyphaDaemon') 'unexpected task name'
    if ($null -eq $script:Current) { throw [Runtime.InteropServices.COMException]::new('Task not found', -2147024894) }
    return $script:Current
}
$folder | Add-Member ScriptMethod RegisterTaskDefinition {
    param($name, $task, $flags, $user, $password, $logon, $sddl)
    Assert ($flags -eq $(if ($null -eq $script:Current) { 34 } else { 36 })) 'wrong creation/update flags'
    Assert ($task.Settings.RestartCount -eq 999 -and $task.Settings.RestartInterval -ceq 'PT1M') 'daemon restart policy is missing or invalid'
    if ($script:Failure -eq 'before') { throw 'failed before registration' }
    $running = if ($null -ne $script:Current) { $script:Current.Running }
    $script:Current = Make-Task $task.RegistrationInfo.Description $task.Actions.First.Path $task.Actions.First.Arguments 'candidate XML' 'candidate SDDL' $running
    if ($script:Failure -eq 'after') { throw 'failed after registration' }
    if ($script:Failure -eq 'uncertain') {
        $script:Current = Make-Task 'other' 'C:\other\hyphad.exe' '--config C:\other\node.toml' 'other XML' 'other SDDL' 'other PID'
        throw 'registration outcome uncertain'
    }
    return $script:Current
}
$folder | Add-Member ScriptMethod RegisterTask {
    param($name, $xml, $flags, $user, $password, $logon, $sddl)
    if ($script:Failure -eq 'restore') { throw 'previous task could not be registered' }
    Assert ($xml -ceq 'original XML' -and $sddl -ceq 'original SDDL' -and $flags -eq 54) 'original definition or security descriptor was lost'
    $script:Current = Make-Task 'original' $script:OldExe $script:OldArgs $xml $sddl $null
    return $script:Current
}
$folder | Add-Member ScriptMethod DeleteTask { param($name, $flags) $script:Current = $null }

$scheduler = [pscustomobject]@{ Folder = $folder }
$scheduler | Add-Member ScriptMethod Connect {}
$scheduler | Add-Member ScriptMethod GetFolder { param($path) return $this.Folder }
$scheduler | Add-Member ScriptMethod NewTask {
    param($flags)
    $actions = [pscustomobject]@{ First = [pscustomobject]@{ Path = $null; Arguments = $null } }
    $actions | Add-Member ScriptMethod Create { param($type) return $this.First }
    $triggers = [pscustomobject]@{}
    $triggers | Add-Member ScriptMethod Create { param($type) return $null }
    return [pscustomobject]@{
        Actions = $actions; Triggers = $triggers
        RegistrationInfo = [pscustomobject]@{ Description = $null }
        Principal = [pscustomobject]@{ UserId = $null; LogonType = $null; RunLevel = $null }
        Settings = [pscustomobject]@{ ExecutionTimeLimit = $null; RestartCount = $null; RestartInterval = $null; DisallowStartIfOnBatteries = $null; StopIfGoingOnBatteries = $null }
    }
}

function New-Object {
    param([string]$ComObject)
    Assert ($ComObject -eq 'Schedule.Service') 'unexpected COM class'
    return $scheduler
}

$script:OldExe = 'C:\路径 with spaces\older-hyphad.exe'
$script:OldArgs = '"--config" "C:\My Node\node.toml" "--socket" "C:\My Node\old.sock" "--api-listen" "127.0.0.1:8221" "--dns-listen" "127.0.0.1:15400"'
$candidateExe = 'C:\新安装\hyphad.exe'
$candidateArgs = '"--config" "C:\My Node\node.toml" ' + ('"--log-file" "C:\Long Path\hyphad.log" ' * 12)

foreach ($scenario in @('before', 'after', 'start', 'restore', 'uncertain', 'success', 'first-start', 'activation-start')) {
    $script:Stops = 0
    $script:Failure = if ($scenario -in @('first-start', 'activation-start')) { 'start' } else { $scenario }
    $script:PublishedIdentity = if ($scenario -eq 'activation-start') { 'candidate identity' } else { 'original identity' }
    $script:Current = if ($scenario -ne 'first-start') { Make-Task 'original' $OldExe $OldArgs 'original XML' 'original SDDL' 'original PID' }
    $script:Request = [pscustomobject]@{ taskName = 'HyphaDaemon'; operation = 'observe' }
    $expected = (& $production | ConvertFrom-Json)
    $script:Request = [pscustomobject]@{ taskName = 'HyphaDaemon'; operation = 'replace'; expected = $expected; marker = 'candidate marker'; executable = $candidateExe; arguments = $candidateArgs }
    $entries = [Collections.Generic.List[string]]::new()
    $caught = $null
    try { & $production | ForEach-Object { $entries.Add($_) } } catch { $caught = $_ }
    switch ($scenario) {
        'before' {
            Assert ($entries -contains 'COM verified that registration was unchanged') "missing pre-registration result: $caught / $entries"
            Assert ($Stops -eq 0 -and $Current.Running -eq 'original PID') 'original instance was disrupted'
        }
        { $_ -in @('after', 'start') } {
            Assert ($entries -contains 'COM restored the original task and running state') 'missing inner rollback result'
            Assert ($Current.Xml -ceq 'original XML' -and $Current.Definition.Actions.First.Path -ceq $OldExe -and $Current.Definition.Actions.First.Arguments -ceq $OldArgs -and $null -ne $Current.Running) 'original registration or prior running state was lost'
            Assert ($Current.Identity -eq 'original identity') 'standalone rollback lost the original identity'
        }
        'activation-start' {
            Assert ($entries -contains 'COM restored the original task and running state') 'missing inner rollback result'
            Assert ($Current.Xml -ceq 'original XML' -and $Current.Identity -eq 'candidate identity') 'stub did not start the original task on the published candidate config'
            $script:Request = [pscustomobject]@{ taskName = 'HyphaDaemon'; operation = 'observe' }
            $inner = (& $production | ConvertFrom-Json)
            Assert ($inner.xml -ceq $expected.xml -and $inner.security -ceq $expected.security -and $inner.enabled -eq $expected.enabled -and $inner.instances.Count -eq 1 -and $inner.instances[0] -ne $expected.instances[0]) 'inner rollback must report a new instance of the original task'
            # The Rust activation rollback detects the changed instance. This
            # exercises the COM restore request it issues after restoring node.toml.
            $script:PublishedIdentity = 'original identity'
            $script:Request = [pscustomobject]@{ taskName = 'HyphaDaemon'; operation = 'restore'; expected = $inner; old = $expected }
            & $production
            Assert ($Current.Xml -ceq $expected.xml -and $Current.Security -ceq $expected.security -and $Current.Enabled -eq $expected.enabled -and $Current.Running -ne $inner.instances[0] -and $Current.Identity -eq 'original identity') 'outer restoration did not restart the original task with the original identity'
        }
        'restore' { Assert (($entries -join '') -match 'COM restoration failed') 'missing inner rollback failure' }
        'uncertain' {
            Assert ($entries -contains 'COM could not determine the replacement outcome') 'missing uncertain result'
            Assert ($Stops -eq 0 -and $Current.Xml -eq 'other XML') 'another registration was modified'
        }
        'success' {
            Assert ($null -eq $caught -and $Current.Definition.Actions.First.Path -ceq $candidateExe -and $Current.Definition.Actions.First.Arguments -ceq $candidateArgs -and $null -ne $Current.Running) "candidate did not start: $caught"
        }
        'first-start' {
            Assert ($null -eq $Current -and $entries -contains 'COM restored the original task and running state') 'failed first install left a task'
        }
    }
    if ($scenario -ne 'success') { Assert ($null -ne $caught) 'stub failure did not propagate' }
    Write-Output "Passed Windows task script stub: $scenario"
}

$script:Stops = 0
$script:Failure = $null
$script:Current = Make-Task 'original' $OldExe $OldArgs 'original XML' 'original SDDL' 'original PID'
$script:Request = [pscustomobject]@{ taskName = 'HyphaDaemon'; operation = 'stop_for_update' }
& $production
Assert ($Stops -eq 1 -and $null -eq $Current.Running) 'update did not stop the registered daemon'
$script:Request = [pscustomobject]@{ taskName = 'HyphaDaemon'; operation = 'resume_after_update_failure' }
& $production
Assert ($null -ne $Current.Running -and $Current.Xml -eq 'original XML') 'failed update did not resume the original daemon'
Write-Output 'Passed Windows task script stub: update and recovery'

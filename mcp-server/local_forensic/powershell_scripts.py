"""Fixed PowerShell scripts run by local-forensic tools.

Each script is a static raw string: inputs reach it only through FORENSIC_*
environment variables set by the calling tool, never by string interpolation.
The scripts only read host state and emit JSON.
"""

from __future__ import annotations

# Used by collect_event_log_internal().
PS_COLLECT_EVENT_LOG_INTERNAL = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$channel = $env:FORENSIC_EVENT_CHANNEL
$ids = @(ConvertFrom-Json $env:FORENSIC_EVENT_IDS_JSON | ForEach-Object { $_ })
$startRaw = $env:FORENSIC_START_TIME_UTC
$endRaw = $env:FORENSIC_END_TIME_UTC
$maxEvents = [int]$env:FORENSIC_MAX_EVENTS

try {
    $filter = @{ LogName = $channel }
    if ($ids.Count -gt 0) { $filter.Id = @($ids | ForEach-Object { [int]$_ }) }
    if ($startRaw) { $filter.StartTime = [DateTimeOffset]::Parse($startRaw).UtcDateTime }
    else { $filter.StartTime = (Get-Date).ToUniversalTime().AddHours(-24) }
    if ($endRaw) { $filter.EndTime = [DateTimeOffset]::Parse($endRaw).UtcDateTime }

    $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $maxEvents -ErrorAction Stop)
    $rows = foreach ($event in ($events | Sort-Object TimeCreated, RecordId -Descending)) {
        $message = $null
        try { $message = $event.FormatDescription() } catch { $message = $event.Message }
        if ($message -and $message.Length -gt 12000) { $message = $message.Substring(0, 12000) + "...[TRUNCATED]" }
        $properties = @($event.Properties | ForEach-Object { if ($_.Value -is [string] -and $_.Value.Length -gt 12000) { $_.Value.Substring(0, 12000) + "...[TRUNCATED]" } else { $_.Value } })
        [PSCustomObject]@{
            record_id = $event.RecordId
            time_created_utc = if ($event.TimeCreated) { $event.TimeCreated.ToUniversalTime().ToString('o') } else { $null }
            event_id = $event.Id
            level = $event.LevelDisplayName
            provider = $event.ProviderName
            machine_name = $event.MachineName
            message = $message
            properties = $properties
        }
    }
    [PSCustomObject]@{
        status = "SUCCESS"
        channel = $channel
        count = $rows.Count
        order = "newest_first"
        events = @($rows)
    } | ConvertTo-Json -Compress -Depth 7
} catch {
    $message = $_.Exception.Message
    $noMatch = $_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $message -match 'No events were found'
    if ($noMatch) {
        # Get-WinEvent also says "no events" for a log that this account may not read.
        try { (New-Object System.Diagnostics.Eventing.Reader.EventLogReader($channel)).Dispose() }
        catch { $noMatch = $false; $message = "The $channel log cannot be read by this account; run elevated. $($_.Exception.Message)" }
    }
    if ($noMatch) {
        [PSCustomObject]@{
            status = "SUCCESS"
            channel = $channel
            count = 0
            events = @()
            note = "No matching events were observed in the requested scope."
        } | ConvertTo-Json -Compress -Depth 4
    } else {
        [PSCustomObject]@{
            status = "FAILED"
            channel = $channel
            error = $message
            events = @()
        } | ConvertTo-Json -Compress -Depth 4
    }
}
'''

# Used by get_forensic_context().
PS_GET_FORENSIC_CONTEXT_HOST = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$errors = @(); $os = $null; $tz = $null
try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { $errors += "OperatingSystem: $($_.Exception.Message)" }
try { $tz = Get-TimeZone -ErrorAction Stop } catch { $errors += "TimeZone: $($_.Exception.Message)" }
[PSCustomObject]@{
    collected_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    hostname = $env:COMPUTERNAME
    user_name = [Environment]::UserName
    user_domain = $env:USERDOMAIN
    is_administrator = $isAdmin
    os_caption = $os.Caption
    os_version = $os.Version
    os_build = $os.BuildNumber
    architecture = $env:PROCESSOR_ARCHITECTURE
    timezone_id = $tz.Id
    errors = $errors
} | ConvertTo-Json -Compress
'''

# Used by get_forensic_context().
PS_GET_FORENSIC_CONTEXT_VERSION = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$paths = @(ConvertFrom-Json $env:FORENSIC_TOOL_PATHS_JSON | ForEach-Object { [string]$_ })
$rows = @()
foreach ($path in $paths) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $item = Get-Item -LiteralPath $path
        $rows += [PSCustomObject]@{
            path = $path
            file_version = $item.VersionInfo.FileVersion
            product_version = $item.VersionInfo.ProductVersion
        }
    }
}
[PSCustomObject]@{ tools = @($rows) } | ConvertTo-Json -Compress -Depth 4
'''

# Used by list_running_processes().
PS_LIST_RUNNING_PROCESSES = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$filters = @(ConvertFrom-Json $env:FORENSIC_PROCESS_FILTERS_JSON | ForEach-Object { $_ })
$rows = @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object `
    ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate, SessionId)

if ($filters.Count -gt 0) {
    $rows = @($rows | Where-Object {
        $row = $_
        foreach ($filter in $filters) {
            if (($filter -match '^\d+$' -and $row.ProcessId -eq [int]$filter) -or
                ($row.Name -and $row.Name -ieq $filter) -or
                ($row.ExecutablePath -and $row.ExecutablePath -ieq $filter)) {
                return $true
            }
        }
        return $false
    })
}

@($rows) | ConvertTo-Json -Compress -Depth 4
'''

# Used by list_loaded_dlls().
PS_LIST_LOADED_DLLS = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$identifier = $env:FORENSIC_PROCESS_IDENTIFIER
try {
    if ($identifier -match '^\d+$') {
        $processes = @(Get-Process -Id ([int]$identifier) -ErrorAction Stop)
    } else {
        $name = [System.IO.Path]::GetFileNameWithoutExtension($identifier)
        $processes = @(Get-Process -Name $name -ErrorAction Stop)
    }

    $results = foreach ($process in $processes) {
        $modules = @()
        $moduleError = $null
        try {
            $modules = @($process.Modules | ForEach-Object {
                [PSCustomObject]@{
                    module_name = $_.ModuleName
                    file_name = $_.FileName
                    file_version = $_.FileVersionInfo.FileVersion
                    company_name = $_.FileVersionInfo.CompanyName
                    product_name = $_.FileVersionInfo.ProductName
                }
            })
        } catch {
            $moduleError = $_.Exception.Message
        }

        [PSCustomObject]@{
            process_name = $process.ProcessName
            process_id = $process.Id
            path = $process.Path
            module_error = $moduleError
            modules = $modules
        }
    }
    @($results) | ConvertTo-Json -Compress -Depth 6
} catch {
    [PSCustomObject]@{
        error = $_.Exception.Message
        process_identifier = $identifier
    } | ConvertTo-Json -Compress
}
'''

# Used by list_services().
PS_LIST_SERVICES = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$filters = @(ConvertFrom-Json $env:FORENSIC_SERVICE_FILTERS_JSON | ForEach-Object { $_ })
$rows = @(Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId, ServiceType)
if ($filters.Count -gt 0) {
    $rows = @($rows | Where-Object {
        $row = $_
        foreach ($filter in $filters) {
            if ($row.Name -ieq $filter -or $row.DisplayName -ieq $filter) { return $true }
        }
        return $false
    })
}
[PSCustomObject]@{ services = @($rows | Select-Object -First 500); total_count = $rows.Count; truncated = ($rows.Count -gt 500) } | ConvertTo-Json -Compress -Depth 4
'''

# Used by list_scheduled_tasks().
PS_LIST_SCHEDULED_TASKS = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$filters = @(ConvertFrom-Json $env:FORENSIC_TASK_FILTERS_JSON | ForEach-Object { $_ })
$maxTasks = [int]$env:FORENSIC_MAX_TASKS
try {
    $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    if ($filters.Count -gt 0) {
        $tasks = @($tasks | Where-Object {
            $task = $_
            foreach ($filter in $filters) {
                if ($task.TaskName -ieq $filter -or (($task.TaskPath + $task.TaskName) -ieq $filter)) { return $true }
            }
            return $false
        })
    }
    $errors = @()
    $rows = foreach ($task in ($tasks | Select-Object -First $maxTasks)) {
        $info = $null
        try { $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop } catch { $errors += "TaskInfo: $($_.Exception.Message)" }
        [PSCustomObject]@{
            task_name = $task.TaskName
            task_path = $task.TaskPath
            state = [string]$task.State
            author = $task.Author
            description = $task.Description
            principal_user_id = $task.Principal.UserId
            principal_logon_type = [string]$task.Principal.LogonType
            run_level = [string]$task.Principal.RunLevel
            actions = @($task.Actions | ForEach-Object {
                [PSCustomObject]@{ execute = $_.Execute; arguments = $_.Arguments; working_directory = $_.WorkingDirectory }
            })
            triggers = @($task.Triggers | ForEach-Object {
                [PSCustomObject]@{ trigger_type = $_.CimClass.CimClassName; enabled = $_.Enabled; start_boundary = $_.StartBoundary; end_boundary = $_.EndBoundary }
            })
            last_run_time_utc = if ($info -and $info.LastRunTime) { $info.LastRunTime.ToUniversalTime().ToString('o') } else { $null }
            next_run_time_utc = if ($info -and $info.NextRunTime) { $info.NextRunTime.ToUniversalTime().ToString('o') } else { $null }
            last_task_result = if ($info) { $info.LastTaskResult } else { $null }
        }
    }
    [PSCustomObject]@{ tasks = @($rows); total_count = $tasks.Count; truncated = ($tasks.Count -gt $maxTasks); error_count = $errors.Count; errors = @($errors | Select-Object -First 10) } | ConvertTo-Json -Compress -Depth 8
} catch {
    [PSCustomObject]@{ error = $_.Exception.Message } | ConvertTo-Json -Compress
}
'''

# Used by list_wmi_subscriptions().
PS_LIST_WMI_SUBSCRIPTIONS = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$errors = @()
$filters = @()
try { $filters = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop | Select-Object Name, Query, QueryLanguage, EventNamespace) } catch { $errors += "filters: $($_.Exception.Message)" }
$commandConsumers = @()
try { $commandConsumers = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction Stop | Select-Object Name, CommandLineTemplate, ExecutablePath, WorkingDirectory) } catch { $errors += "commandConsumers: $($_.Exception.Message)" }
$scriptConsumers = @()
try { $scriptConsumers = @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop | Select-Object Name, ScriptingEngine, ScriptFileName, ScriptText) } catch { $errors += "scriptConsumers: $($_.Exception.Message)" }
$bindings = @()
try { $bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop | Select-Object Filter, Consumer) } catch { $errors += "bindings: $($_.Exception.Message)" }
[PSCustomObject]@{ filters = $filters; command_line_consumers = $commandConsumers; active_script_consumers = $scriptConsumers; bindings = $bindings; errors = $errors } | ConvertTo-Json -Compress -Depth 7
'''

# Used by collect_defender_context().
PS_COLLECT_DEFENDER_CONTEXT = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$maxDetections = [int]$env:FORENSIC_MAX_DETECTIONS
$status = $null; $preference = $null; $detections = @(); $errors = @()
try { $status = Get-MpComputerStatus -ErrorAction Stop } catch { $errors += "Get-MpComputerStatus: $($_.Exception.Message)" }
try { $preference = Get-MpPreference -ErrorAction Stop } catch { $errors += "Get-MpPreference: $($_.Exception.Message)" }
try { $detections = @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending) } catch { $errors += "Get-MpThreatDetection: $($_.Exception.Message)" }
[PSCustomObject]@{
    status = if ($status) { [PSCustomObject]@{
        am_service_enabled = $status.AMServiceEnabled
        antivirus_enabled = $status.AntivirusEnabled
        antispyware_enabled = $status.AntispywareEnabled
        behavior_monitor_enabled = $status.BehaviorMonitorEnabled
        real_time_protection_enabled = $status.RealTimeProtectionEnabled
        ioav_protection_enabled = $status.IoavProtectionEnabled
        nise_enabled = $status.NISEnabled
        tamper_protection_source = $status.TamperProtectionSource
        antivirus_signature_version = $status.AntivirusSignatureVersion
        antivirus_signature_last_updated_utc = if ($status.AntivirusSignatureLastUpdated) { $status.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { $null }
        full_scan_age = $status.FullScanAge
        quick_scan_age = $status.QuickScanAge
    }} else { $null }
    exclusions = if ($preference) { [PSCustomObject]@{
        paths = @($preference.ExclusionPath)
        processes = @($preference.ExclusionProcess)
        extensions = @($preference.ExclusionExtension)
        ip_addresses = @($preference.ExclusionIpAddress)
    }} else { $null }
    total_detection_count = $detections.Count
    detections_truncated = ($detections.Count -gt $maxDetections)
    truncated = ($detections.Count -gt $maxDetections)
    detections = @($detections | Select-Object -First $maxDetections | ForEach-Object {
        [PSCustomObject]@{
            threat_id = $_.ThreatID
            threat_name = $_.ThreatName
            action_success = $_.ActionSuccess
            initial_detection_time_utc = if ($_.InitialDetectionTime) { $_.InitialDetectionTime.ToUniversalTime().ToString('o') } else { $null }
            resources = @($_.Resources)
            process_name = $_.ProcessName
            domain_user = $_.DomainUser
            threat_status_id = $_.ThreatStatusID
        }
    })
    errors = $errors
} | ConvertTo-Json -Compress -Depth 8
'''

# Used by list_local_users_and_admins().
PS_LIST_LOCAL_USERS_AND_ADMINS = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$errors = @(); $users = @(); $admins = @()
try { $users = @(Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, LastLogon, PasswordRequired, PasswordExpires, UserMayChangePassword, SID, Description) } catch { $errors += "Get-LocalUser: $($_.Exception.Message)" }
try {
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $admins = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource, SID)
} catch { $errors += "Get-LocalGroupMember: $($_.Exception.Message)" }
[PSCustomObject]@{ users = $users; administrators = $admins; errors = $errors } | ConvertTo-Json -Compress -Depth 6
'''

# Used by collect_network_context().
PS_COLLECT_NETWORK_CONTEXT = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$maxEntries = [int]$env:FORENSIC_MAX_ENTRIES
$errors = @(); $dns = @(); $routes = @(); $neighbors = @(); $proxy = $null
try { $dns = @(Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, Name, Data, Type, Status, TimeToLive) } catch { $errors += "Get-DnsClientCache: $($_.Exception.Message)" }
try { $routes = @(Get-NetRoute -ErrorAction Stop | Sort-Object RouteMetric | Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric, State, Protocol) } catch { $errors += "Get-NetRoute: $($_.Exception.Message)" }
try { $neighbors = @(Get-NetNeighbor -ErrorAction Stop | Select-Object IPAddress, LinkLayerAddress, State, InterfaceAlias) } catch { $errors += "Get-NetNeighbor: $($_.Exception.Message)" }
try {
    $proxyKey = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    $proxy = [PSCustomObject]@{ proxy_enable = $proxyKey.ProxyEnable; proxy_server = $proxyKey.ProxyServer; auto_config_url = $proxyKey.AutoConfigURL }
} catch { $errors += "ProxyContext: $($_.Exception.Message)" }
[PSCustomObject]@{
    dns_cache = @($dns | Select-Object -First $maxEntries)
    routes = @($routes | Select-Object -First $maxEntries)
    neighbors = @($neighbors | Select-Object -First $maxEntries)
    dns_cache_total_count = $dns.Count; dns_cache_truncated = ($dns.Count -gt $maxEntries)
    routes_total_count = $routes.Count; routes_truncated = ($routes.Count -gt $maxEntries)
    neighbors_total_count = $neighbors.Count; neighbors_truncated = ($neighbors.Count -gt $maxEntries)
    truncated = ($dns.Count -gt $maxEntries -or $routes.Count -gt $maxEntries -or $neighbors.Count -gt $maxEntries)
    proxy = $proxy; errors = $errors
} | ConvertTo-Json -Compress -Depth 7
'''

# Used by get_file_metadata().
PS_GET_FILE_METADATA = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$path = $env:FORENSIC_FILE_PATH
$includeHashes = $env:FORENSIC_INCLUDE_HASHES -eq '1'
try {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        [PSCustomObject]@{ exists = $false; path = $path } | ConvertTo-Json -Compress
        exit 0
    }
    $item = Get-Item -LiteralPath $path -Force
    $errors = @()
    $streams = @()
    try { $streams = @(Get-Item -LiteralPath $path -Stream * -ErrorAction Stop | Select-Object Stream, Length) } catch { $errors += "AlternateDataStreams: $($_.Exception.Message)" }
    $hashes = $null
    if ($includeHashes) {
        $hashes = [PSCustomObject]@{
            sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            sha1 = (Get-FileHash -LiteralPath $path -Algorithm SHA1).Hash
            md5 = (Get-FileHash -LiteralPath $path -Algorithm MD5).Hash
        }
    }
    [PSCustomObject]@{
        exists = $true
        path = $item.FullName
        length = $item.Length
        attributes = [string]$item.Attributes
        creation_time_utc = $item.CreationTimeUtc.ToString('o')
        last_write_time_utc = $item.LastWriteTimeUtc.ToString('o')
        last_access_time_utc = $item.LastAccessTimeUtc.ToString('o')
        version = [PSCustomObject]@{
            file_description = $item.VersionInfo.FileDescription
            company_name = $item.VersionInfo.CompanyName
            product_name = $item.VersionInfo.ProductName
            file_version = $item.VersionInfo.FileVersion
            product_version = $item.VersionInfo.ProductVersion
            original_filename = $item.VersionInfo.OriginalFilename
            internal_name = $item.VersionInfo.InternalName
        }
        hashes = $hashes
        alternate_data_streams = $streams
        errors = $errors
    } | ConvertTo-Json -Compress -Depth 6
} catch {
    [PSCustomObject]@{ error = $_.Exception.Message; path = $path } | ConvertTo-Json -Compress
}
'''


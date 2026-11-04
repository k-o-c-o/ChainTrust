param(
    [string]$OutputPath = ".\chaintrust_live_acquisition.json"
)

$ErrorActionPreference = "Continue"
$collectionErrors = [System.Collections.Generic.List[string]]::new()

function Add-CollectionError {
    param([string]$Message)
    $collectionErrors.Add($Message)
}

$startTime = [DateTime]::UtcNow

# System information
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop

    $systemInfo = @{
        hostname       = $env:COMPUTERNAME
        username       = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        os_name        = $os.Caption
        os_version     = $os.Version
        os_build       = $os.BuildNumber
        architecture   = $os.OSArchitecture
        manufacturer   = $computer.Manufacturer
        model          = $computer.Model
        boot_time_utc  = $os.LastBootUpTime.ToUniversalTime().ToString("o")
        is_admin       = (
            [Security.Principal.WindowsPrincipal]::new(
                [Security.Principal.WindowsIdentity]::GetCurrent()
            )
        ).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator
        )
    }
}
catch {
    Add-CollectionError "System information: $_"
    $systemInfo = @{}
}

# Process metadata
$processes = @()

try {
    $processList = Get-CimInstance Win32_Process -ErrorAction Stop

    foreach ($p in $processList) {
        $processes += [PSCustomObject]@{
            process_id       = $p.ProcessId
            parent_process_id = $p.ParentProcessId
            name             = $p.Name
            executable_path  = $p.ExecutablePath
            command_line     = $p.CommandLine
            creation_date    = if ($p.CreationDate) {
                $p.CreationDate.ToUniversalTime().ToString("o")
            } else {
                $null
            }
        }
    }
}
catch {
    Add-CollectionError "Process acquisition: $_"
}

# Loaded modules / DLLs
$modules = @()

try {
    foreach ($p in Get-Process -ErrorAction Stop) {
        try {
            foreach ($m in $p.Modules) {
                $modules += [PSCustomObject]@{
                    process_id   = $p.Id
                    process_name = $p.ProcessName
                    module_name  = $m.ModuleName
                    module_path  = $m.FileName
                    base_address = $m.BaseAddress.ToInt64()
                    memory_size  = $m.ModuleMemorySize
                }
            }
        }
        catch {
            Add-CollectionError (
                "Module acquisition for PID $($p.Id): $_"
            )
        }
    }
}
catch {
    Add-CollectionError "Process module enumeration: $_"
}

# Windows services
$services = @()

try {
    $services = @(
        Get-CimInstance Win32_Service -ErrorAction Stop |
        Select-Object Name, DisplayName, State, StartMode,
                      StartName, ProcessId, PathName
    )
}
catch {
    Add-CollectionError "Service acquisition: $_"
}

# Active TCP connections
$tcpConnections = @()

try {
    $tcpConnections = @(
        Get-NetTCPConnection -ErrorAction Stop |
        Select-Object LocalAddress, LocalPort,
                      RemoteAddress, RemotePort,
                      State, OwningProcess
    )
}
catch {
    Add-CollectionError "TCP acquisition: $_"
}

# UDP endpoints
$udpEndpoints = @()

try {
    $udpEndpoints = @(
        Get-NetUDPEndpoint -ErrorAction Stop |
        Select-Object LocalAddress, LocalPort, OwningProcess
    )
}
catch {
    Add-CollectionError "UDP acquisition: $_"
}

# Network interfaces
$networkInterfaces = @()

try {
    $networkInterfaces = @(
        Get-NetIPConfiguration -ErrorAction Stop |
        Select-Object InterfaceAlias, InterfaceIndex,
                      IPv4Address, IPv6Address,
                      IPv4DefaultGateway, DNSServer
    )
}
catch {
    Add-CollectionError "Network interface acquisition: $_"
}

$endTime = [DateTime]::UtcNow

# Evidence package
$evidence = [PSCustomObject]@{
    schema_version = "1.0"
    acquisition = @{
        collector       = "ChainTrust Windows Live Collector"
        collector_version = "1.0"
        acquisition_type = "live_system_artefact_collection"
        started_at_utc = $startTime.ToString("o")
        completed_at_utc = $endTime.ToString("o")
        duration_seconds = ($endTime - $startTime).TotalSeconds
        status = if ($collectionErrors.Count -eq 0) {
            "complete"
        } else {
            "partial"
        }
        errors = @($collectionErrors)
    }

    system             = $systemInfo
    processes          = @($processes)
    loaded_modules     = @($modules)
    services           = @($services)
    tcp_connections    = @($tcpConnections)
    udp_endpoints      = @($udpEndpoints)
    network_interfaces = @($networkInterfaces)
}

# Write UTF-8 JSON without BOM
$json = $evidence | ConvertTo-Json -Depth 10

$resolvedPath = [System.IO.Path]::GetFullPath($OutputPath)

[System.IO.File]::WriteAllText(
    $resolvedPath,
    $json,
    [System.Text.UTF8Encoding]::new($false)
)

Write-Host ""
Write-Host "ChainTrust acquisition completed."
Write-Host "Status: $($evidence.acquisition.status)"
Write-Host "Processes: $($processes.Count)"
Write-Host "Loaded modules: $($modules.Count)"
Write-Host "Services: $($services.Count)"
Write-Host "TCP connections: $($tcpConnections.Count)"
Write-Host "UDP endpoints: $($udpEndpoints.Count)"
Write-Host "Collection errors: $($collectionErrors.Count)"
Write-Host "Evidence: $resolvedPath"
[CmdletBinding()]
param(
    [string]$OutputDirectory = "release-output/windows"
)

$ErrorActionPreference = "Stop"
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Invoke-Checked {
    param([string]$Command, [string[]]$Arguments)
    $result = & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Command failed with exit code $LASTEXITCODE."
    }
    return ($result -join "`n").Trim()
}

function Save-Evidence {
    param([string]$Name, [string]$Content)
    [IO.File]::WriteAllText((Join-Path $OutputDirectory $Name), "$Content`n", $Utf8)
}

if ($env:OS -ne "Windows_NT") {
    throw "Run this rehearsal on Windows with Docker Desktop."
}

$Project = "sentinelflow-windows-" + [guid]::NewGuid().ToString("N")
$Overrides = @{
    SENTINELFLOW_HOST_PORT = "0"
    SENTINELFLOW_DB_PASSWORD = [guid]::NewGuid().ToString("N")
    SENTINELFLOW_APP_DATABASE_URL = $null
    SENTINELFLOW_MIGRATION_DATABASE_URL = $null
    SENTINELFLOW_REVISION = $null
}
$Previous = @{}
$Started = $false
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $Revision = Invoke-Checked git @("rev-parse", "HEAD")
    if (Invoke-Checked git @("status", "--porcelain", "--untracked-files=all")) {
        throw "The Windows release rehearsal needs a clean checkout so the image matches $Revision."
    }
    if (Test-Path -LiteralPath $OutputDirectory) {
        throw "Choose a new output directory to keep previous rehearsal evidence."
    }
    $OutputDirectory = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
    $EmptyEnvFile = Join-Path $OutputDirectory ".compose-empty"
    [IO.File]::WriteAllText($EmptyEnvFile, "", $Utf8)
    $Compose = @("compose", "--project-name", $Project, "--file", "compose.yaml", "--env-file", $EmptyEnvFile)

    $Overrides["SENTINELFLOW_REVISION"] = $Revision
    foreach ($Key in $Overrides.Keys) {
        $Previous[$Key] = [Environment]::GetEnvironmentVariable($Key, "Process")
        [Environment]::SetEnvironmentVariable($Key, $Overrides[$Key], "Process")
    }
    $Docker = Invoke-Checked docker @("info", "--format", "{{.OperatingSystem}} / {{.OSType}} / {{.Architecture}}")
    if ($Docker -notmatch "^Docker Desktop / linux / ") {
        throw "Expected Docker Desktop with Linux containers, got $Docker."
    }

    $null = Invoke-Checked docker ($Compose + @("config", "--quiet"))
    $Started = $true
    $null = Invoke-Checked docker ($Compose + @("up", "--build", "--wait", "--wait-timeout", "180"))
    $Binding = Invoke-Checked docker ($Compose + @("port", "app", "8000"))
    if ($Binding -notmatch "^127\.0\.0\.1:[1-9][0-9]{0,4}$") {
        throw "Unexpected app binding $Binding."
    }
    $Readiness = Invoke-Checked curl.exe @("--fail", "--silent", "--show-error", "--max-time", "10", "http://$Binding/ready")
    if (($Readiness | ConvertFrom-Json).status -ne "ready") {
        throw "The application reported an unexpected readiness status."
    }

    $Head = Invoke-Checked docker ($Compose + @("exec", "-T", "db", "psql", "-U", "sentinelflow", "-Atc",
        "SELECT version_num FROM alembic_version"))
    $App = Invoke-Checked docker ($Compose + @("ps", "-q", "app"))
    $Image = Invoke-Checked docker @("inspect", "--format", "{{.Image}}", $App)
    $ImageInfo = Invoke-Checked docker @("image", "inspect", $Image) | ConvertFrom-Json
    $Label = $ImageInfo.Config.Labels.'org.opencontainers.image.revision'
    if ($Label -cne $Revision) {
        throw "Built image revision $Label differs from checkout $Revision."
    }

    $Acceptance = Invoke-Checked docker ($Compose + @("exec", "-T", "app", "python", "-m", "sentinelflow.acceptance",
        "--revision", $Revision))
    $Benchmark = Invoke-Checked docker ($Compose + @("exec", "-T", "app", "python", "-m", "sentinelflow.benchmark", "--layered"))
    Save-Evidence "readiness.json" $Readiness
    Save-Evidence "acceptance.json" $Acceptance
    Save-Evidence "benchmark.json" $Benchmark
    Save-Evidence "windows.json" ([ordered]@{
        revision = $Revision
        migration_head = $Head
        binding = $Binding
        windows_version = [Environment]::OSVersion.VersionString
        docker_platform = $Docker
        docker_version = Invoke-Checked docker @("version", "--format", "{{.Client.Version}} / {{.Server.Version}}")
        compose_version = Invoke-Checked docker ($Compose + @("version", "--short"))
        app_image = $Image
        image_revision = $Label
        checked_at_utc = [DateTime]::UtcNow.ToString("o")
    } | ConvertTo-Json)

    $Hashes = Get-ChildItem -LiteralPath $OutputDirectory -Filter "*.json" -File | Sort-Object Name | ForEach-Object {
        $Hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$Hash  ./$($_.Name)"
    }
    Save-Evidence "SHA256SUMS" ($Hashes -join "`n")
    Write-Output "Windows release evidence: $OutputDirectory"
} finally {
    try {
        if ($Started) {
            $null = Invoke-Checked docker ($Compose + @("down", "--volumes"))
        }
    } finally {
        if ($EmptyEnvFile -and (Test-Path -LiteralPath $EmptyEnvFile)) {
            Remove-Item -LiteralPath $EmptyEnvFile
        }
        foreach ($Key in $Previous.Keys) {
            [Environment]::SetEnvironmentVariable($Key, $Previous[$Key], "Process")
        }
        Pop-Location
    }
}

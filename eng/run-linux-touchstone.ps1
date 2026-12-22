param(
    [string]$Framework = "net10.0",
    [string]$ImageName = "ocifs-seam-linux-touchstone:1",
    [string]$ContainerName = "ocifs-seam-linux-touchstone",
    [string]$PackageVolume = "ocifs-seam-linux-touchstone-nuget",
    [string]$OutputDirectory = "",
    [string]$TouchstoneArguments = ""
)

# Runs the shared Touchstone suite (src/Test.Automated) on Linux in Docker, as root and as an unprivileged user, so
# Linux-only behavior (no native DOS attributes, case-sensitive names, root ignoring permission bits) is exercised.
# The image is the .NET 10 SDK with the .NET 8 runtime added. NuGet packages are restored into a named volume that is
# kept between runs; pass -PackageVolume "" to use a throw-away cache.

$ErrorActionPreference = "Stop"
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$dockerContext = Join-Path $PSScriptRoot "docker/linux-touchstone"

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ("ocifs-linux-touchstone-" + [Guid]::NewGuid().ToString("N"))
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

if (-not $IsWindows) {
    chmod 777 $OutputDirectory
}

docker build -t $ImageName $dockerContext
if ($LASTEXITCODE -ne 0) { throw "docker build failed." }

$arguments = @(
    "run", "--rm", "--name", $ContainerName,
    "-v", "${repositoryRoot}:/repo:ro",
    "-v", "${OutputDirectory}:/out",
    "-e", "OCIFS_FRAMEWORK=$Framework",
    "-e", "OCIFS_TOUCHSTONE_ARGS=$TouchstoneArguments"
)

if (-not [string]::IsNullOrWhiteSpace($PackageVolume)) {
    $arguments += @("-v", "${PackageVolume}:/nuget", "-e", "NUGET_PACKAGES=/nuget")
}

$arguments += @($ImageName, "bash", "/repo/eng/docker/linux-touchstone/run-suite.sh")
docker @arguments
if ($LASTEXITCODE -ne 0) { throw "The Linux Touchstone container failed." }

Write-Host "Results: $OutputDirectory (root.json, root.txt, touchstone.json, touchstone.txt)"

foreach ($account in @("root", "touchstone")) {
    $summary = Select-String -Path (Join-Path $OutputDirectory "$account.txt") -Pattern "^Total" | Select-Object -First 1
    Write-Host "${account}: $($summary.Line)"
}

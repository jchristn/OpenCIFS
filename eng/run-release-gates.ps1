param(
    [string]$Configuration = "Release",
    [string]$Framework = "net8.0"
)

$ErrorActionPreference = "Stop"

$repositoryRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$buildValidatorProjectPath = Join-Path $repositoryRoot "eng/OpenCIFS.Build/OpenCIFS.Build.csproj"

function Invoke-ChildPowerShellScript {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )

    & powershell -ExecutionPolicy Bypass -File $ScriptPath @Arguments
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

function Invoke-BuildValidator {
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [Parameter(Mandatory = $true)][string]$Path
    )

    dotnet run --project $buildValidatorProjectPath --configuration $Configuration --no-launch-profile -- $Command $Path
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

# The full release gate needs Windows. run-integration-gates.ps1 runs run-windows-client-interop.ps1, which maps the
# sample share with New-SmbMapping (the Windows built-in SMB client), and validate-release-artifacts.ps1 then requires
# that run's windows-client-smoke.json for every dialect (SMB 2.0.2, 2.1, 3.0.2, 3.1.1) plus same-day verification
# dates in docs/coverage-matrix.md and docs/interop-matrix.md. None of that can be produced on Linux or macOS, so there
# the gate runs only the checks that do not depend on Windows evidence, and says so.
$runningOnWindows = $IsWindows -or $PSVersionTable.PSEdition -eq "Desktop"

if (-not $runningOnWindows) {
    Write-Host "Skipping the Windows release gate: this host is not Windows."
    Write-Host "  The full gate (eng/run-integration-gates.ps1, eng/run-soak-smoke.ps1, eng/validate-release-artifacts.ps1)"
    Write-Host "  needs the Windows built-in SMB client (New-SmbMapping) and same-day Windows interop evidence for every"
    Write-Host "  dialect. Run eng/run-release-gates.ps1 from Windows PowerShell on a Windows host for the full gate."
    Write-Host "  On this host, the cross-platform suite runs in CI (.github/workflows/tests.yaml) and through"
    Write-Host "  'dotnet run --project src/Test.Automated'; the Docker conformance lanes are in docs/conformance.md."
    Write-Host ""
    Write-Host "Running the release validators that need no Windows evidence:"

    Invoke-BuildValidator -Command "validate-coverage" -Path (Join-Path $repositoryRoot "docs/coverage-matrix.md")
    Invoke-BuildValidator -Command "validate-interop" -Path (Join-Path $repositoryRoot "docs/interop-matrix.md")
    Invoke-BuildValidator -Command "validate-package-graph" -Path (Join-Path $repositoryRoot "src")
    Invoke-BuildValidator -Command "validate-package-claims" -Path $repositoryRoot
    Invoke-BuildValidator -Command "validate-source-audit" -Path $repositoryRoot

    Write-Host ""
    Write-Host "Release validators passed. The Windows release gate was skipped (not a Windows host)."
    exit 0
}

$commonArguments = @(
    "-Configuration", $Configuration,
    "-Framework", $Framework
)

Invoke-ChildPowerShellScript -ScriptPath (Join-Path $PSScriptRoot "run-integration-gates.ps1") -Arguments $commonArguments
Invoke-ChildPowerShellScript -ScriptPath (Join-Path $PSScriptRoot "run-soak-smoke.ps1") -Arguments $commonArguments
Invoke-ChildPowerShellScript -ScriptPath (Join-Path $PSScriptRoot "validate-release-artifacts.ps1") -Arguments @(
    "-Configuration", $Configuration
)

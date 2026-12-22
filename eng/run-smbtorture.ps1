param(
    [string]$Framework = "net10.0",
    [string]$Configuration = "Release",
    [string[]]$Tests = @(
        "smb2.create",
        "smb2.read",
        "smb2.rename",
        "smb2.dir",
        "smb2.getinfo",
        "smb2.setinfo",
        "smb2.delete-on-close-perms",
        "smb2.lock",
        "smb2.oplock",
        "smb2.lease"
    ),
    [string]$NamePrefix = "opencifs-smbtorture",
    [string]$ExpectedFailuresPath = "",
    [string]$OutputDirectory = "",
    [switch]$KeepImages
)

# Runs Samba's smbtorture SMB2 tests against Sample.OpenCifsServer serving an in-memory share
# (--share-storage in-memory). Both sides run in Linux containers on a private Docker network, so no host port is
# published and the run does not depend on the host's SMB or crypto support.
#
# Every failing subtest must be listed, with a reason, in eng/smbtorture/expected-failures.txt; a listed subtest that
# passes is reported too, so the list stays exact. The script exits non-zero on any difference.
#
# Docker objects created (all removed at the end): images <prefix>-server:1 and <prefix>:bookworm (kept with
# -KeepImages), network <prefix>-net, containers <prefix>-server and <prefix>-client-*.

$ErrorActionPreference = "Stop"
$repositoryRoot = Split-Path -Parent $PSScriptRoot

if ([string]::IsNullOrWhiteSpace($ExpectedFailuresPath)) {
    $ExpectedFailuresPath = Join-Path $PSScriptRoot "smbtorture/expected-failures.txt"
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $repositoryRoot "artifacts/smbtorture"
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$publishDirectory = Join-Path $OutputDirectory "sample-server"
$serverImage = "$NamePrefix-server:1"
$tortureImage = "${NamePrefix}:bookworm"
$networkName = "$NamePrefix-net"
$serverContainer = "$NamePrefix-server"
$serverAlias = "opencifs"
$userName = "alice"
$password = "Password123!"

function Assert-LastExitCode {
    param([Parameter(Mandatory = $true)][string]$Message)

    if ($LASTEXITCODE -ne 0) {
        throw $Message
    }
}

function Read-ExpectedFailures {
    param([Parameter(Mandatory = $true)][string]$Path)

    $entries = @{}

    foreach ($line in Get-Content -Path $Path) {
        $trimmed = $line.Trim()

        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith("#")) {
            continue
        }

        $separator = $trimmed.IndexOf("#")

        if ($separator -lt 0) {
            throw "Expected-failures entry '$trimmed' has no '# reason'."
        }

        $entries[$trimmed.Substring(0, $separator).Trim()] = $trimmed.Substring($separator + 1).Trim()
    }

    return $entries
}

function Remove-DockerObjects {
    $containers = @(& docker ps -aq --filter "name=^$NamePrefix-" 2>$null)

    foreach ($container in $containers) {
        if (-not [string]::IsNullOrWhiteSpace($container)) {
            & docker rm -f $container 2>$null | Out-Null
        }
    }

    & docker network rm $networkName 2>$null | Out-Null
}

$expected = Read-ExpectedFailures -Path $ExpectedFailuresPath
$results = [System.Collections.Generic.List[object]]::new()

try {
    Remove-DockerObjects
    & dotnet publish (Join-Path $repositoryRoot "src/Sample.OpenCifsServer/Sample.OpenCifsServer.csproj") -c $Configuration -f $Framework -o $publishDirectory -p:NuGetAudit=false
    Assert-LastExitCode "Publishing Sample.OpenCifsServer failed."

    $serverDockerfile = Join-Path $OutputDirectory "Dockerfile.server"
    Set-Content -Path $serverDockerfile -Value @(
        "FROM mcr.microsoft.com/dotnet/runtime:10.0",
        "COPY sample-server/ /app/",
        "WORKDIR /app",
        "ENTRYPOINT [""dotnet"", ""/app/Sample.OpenCifsServer.dll""]"
    )
    & docker build -t $serverImage -f $serverDockerfile $OutputDirectory
    Assert-LastExitCode "Building the server image failed."
    & docker build -t $tortureImage (Join-Path $PSScriptRoot "docker/smbtorture")
    Assert-LastExitCode "Building the smbtorture image failed."

    & docker network create $networkName | Out-Null
    Assert-LastExitCode "Creating the Docker network failed."
    & docker run -d --name $serverContainer --network $networkName --network-alias $serverAlias $serverImage `
        --config /app/torture.json --share-storage in-memory --bind-address 0.0.0.0 --bind-port 445 `
        --account-username $userName --account-domain WORKGROUP --account-password $password `
        --require-signing false --require-encryption-for-smb3 false | Out-Null
    Assert-LastExitCode "Starting the server container failed."
    Start-Sleep -Seconds 3

    $index = 0

    foreach ($test in $Tests) {
        $index++
        $logPath = Join-Path $OutputDirectory ($test + ".log")
        $output = @(& docker run --rm --name "$NamePrefix-client-$index" --network $networkName $tortureImage `
            smbtorture "//$serverAlias/share" -U "WORKGROUP/$userName%$password" --option=torture:sharedelay=0 $test 2>&1 | ForEach-Object { "$_" })
        $output | Set-Content -Path $logPath

        foreach ($line in $output) {
            if ($line -match '^(success|failure|error|skip|xfail): (.+?)( \[.*)?$') {
                $outcome = $Matches[1]
                $name = $Matches[2].Trim()
                $fullName = if ($name.StartsWith($test)) { $name } else { "$test.$name" }
                $results.Add([pscustomobject]@{ Test = $fullName; Outcome = $outcome })
            }
        }
    }
}
finally {
    if (Test-Path $OutputDirectory) {
        & docker logs $serverContainer 2>&1 | ForEach-Object { "$_" } | Out-File -FilePath (Join-Path $OutputDirectory "server.log") -Encoding utf8
    }

    Remove-DockerObjects

    if (-not $KeepImages) {
        & docker rmi -f $serverImage $tortureImage 2>$null | Out-Null
    }
}

$unexpectedFailures = @()
$unexpectedSuccesses = @()

foreach ($result in $results) {
    $failed = $result.Outcome -eq "failure" -or $result.Outcome -eq "error"

    if ($failed -and -not $expected.ContainsKey($result.Test)) {
        $unexpectedFailures += $result.Test
    }

    if ($result.Outcome -eq "success" -and $expected.ContainsKey($result.Test)) {
        $unexpectedSuccesses += $result.Test
    }
}

$summary = [pscustomobject]@{
    total = $results.Count
    passed = @($results | Where-Object { $_.Outcome -eq "success" }).Count
    failed = @($results | Where-Object { $_.Outcome -eq "failure" -or $_.Outcome -eq "error" }).Count
    skipped = @($results | Where-Object { $_.Outcome -eq "skip" }).Count
    unexpected_failures = $unexpectedFailures
    unexpected_successes = $unexpectedSuccesses
    results = $results
}
$summary | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $OutputDirectory "summary.json")
Write-Host "smbtorture: total $($summary.total), passed $($summary.passed), failed $($summary.failed), skipped $($summary.skipped)"

foreach ($name in $unexpectedFailures) {
    Write-Host "UNEXPECTED FAILURE: $name"
}

foreach ($name in $unexpectedSuccesses) {
    Write-Host "UNEXPECTED SUCCESS (remove from expected-failures.txt): $name"
}

if ($results.Count -eq 0) {
    throw "smbtorture reported no results; see $OutputDirectory."
}

if ($unexpectedFailures.Count -ne 0 -or $unexpectedSuccesses.Count -ne 0) {
    exit 1
}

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
    # Per-dialect conformance: SMB2_02, SMB2_10, SMB3_00, SMB3_02, SMB3_11, or all (comma-separated lists work too).
    # Empty keeps the original run: no protocol pinning, the default test list, eng/smbtorture/expected-failures.txt.
    [string[]]$Dialect = @(),
    # Wall-clock bound for one smbtorture suite, then for one subtest when a suite is resumed after a hang.
    [int]$SuiteTimeoutSeconds = 600,
    [int]$SubtestTimeoutSeconds = 120,
    # Debian release of the smbtorture image: bookworm (Samba 4.17, the default) or trixie (Samba 4.22, which has
    # smb2.dirlease and the later smb2.lease subtests).
    [ValidateSet("bookworm", "trixie")]
    [string]$SambaRelease = "bookworm",
    [switch]$KeepImages
)

# Runs Samba's smbtorture SMB2 tests against Sample.OpenCifsServer serving an in-memory share
# (--share-storage in-memory). Both sides run in Linux containers on a private Docker network, so no host port is
# published and the run does not depend on the host's SMB or crypto support.
#
# Without -Dialect, every failing subtest must be listed, with a reason, in eng/smbtorture/expected-failures.txt.
# With -Dialect, smbtorture is pinned to that dialect ("--option=client min protocol=X" and "--option=client max
# protocol=X"), runs the wider conformance list ($ConformanceTests below) and compares against
# eng/smbtorture/expected-failures-<dialect>.txt. Those files hold two kinds of entries, each with a reason:
#   <suite>.<subtest>  # reason          an expected failure (a hang counts as a failure)
#   exclude <suite>[.<subtest>]  # reason a test that does not apply to the dialect; it is not run (suite) or its
#                                         result is not counted (subtest)
# A listed subtest that passes is reported too, so the lists stay exact. The script exits non-zero on any difference.
#
# Every smbtorture run is bounded by coreutils timeout in the container. When a suite times out, the subtest that was
# running is recorded as a failure with outcome "timeout" (or "crash" when smbtorture exits mid-subtest, for example
# on a client panic), and the suite's remaining subtests run one at a time.
#
# Docker objects created (all removed at the end): images <prefix>-server:1 and <prefix>:<SambaRelease> (kept with
# -KeepImages), network <prefix>-net, containers <prefix>-server and <prefix>-client-*.

$ErrorActionPreference = "Stop"
$repositoryRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "common/OpenCifsConformanceDocker.ps1")

# smb2.streams is left out: the in-memory share does not report FILE_NAMED_STREAMS, so every subtest would fail on
# its first named-stream create. smb2.maxfid opens files until the server refuses; it is bounded by the timeout.
$ConformanceTests = @(
    "smb2.connect",
    "smb2.create",
    "smb2.read",
    "smb2.rw",
    "smb2.getinfo",
    "smb2.setinfo",
    "smb2.dir",
    "smb2.rename",
    "smb2.delete-on-close-perms",
    "smb2.lock",
    "smb2.oplock",
    "smb2.lease",
    "smb2.durable-open",
    "smb2.durable-v2-open",
    "smb2.compound",
    "smb2.credits",
    "smb2.ioctl",
    "smb2.notify",
    "smb2.session",
    "smb2.sharemode",
    "smb2.maxfid",
    "smb2.acls",
    "smb2.maximum_allowed"
)

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $repositoryRoot "artifacts/smbtorture"
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
# Docker image and container names must be lowercase.
$NamePrefix = $NamePrefix.ToLowerInvariant()
$serverImage = "$NamePrefix-server:1"
$tortureImage = "${NamePrefix}:$SambaRelease"
$networkName = "$NamePrefix-net"
$serverContainer = "$NamePrefix-server"
$serverAlias = "opencifs"
$userName = "alice"
$password = "Password123!"
$script:ClientIndex = 0

function Read-ExpectedFailures {
    param([Parameter(Mandatory = $true)][string]$Path)

    $entries = [pscustomobject]@{ Failures = @{}; Exclusions = @{} }

    foreach ($line in Get-Content -Path $Path) {
        $trimmed = $line.Trim()

        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith("#")) {
            continue
        }

        $separator = $trimmed.IndexOf("#")

        if ($separator -lt 0) {
            throw "Expected-failures entry '$trimmed' in $Path has no '# reason'."
        }

        $name = $trimmed.Substring(0, $separator).Trim()
        $reason = $trimmed.Substring($separator + 1).Trim()

        if ($reason.Length -eq 0) {
            throw "Expected-failures entry '$trimmed' in $Path has an empty reason."
        }

        if ($name.StartsWith("exclude ")) {
            $entries.Exclusions[$name.Substring(8).Trim()] = $reason
        }
        else {
            $entries.Failures[$name] = $reason
        }
    }

    return $entries
}

function Invoke-Torture {
    # Runs one smbtorture test name under a timeout; returns the output lines and whether it timed out.
    param(
        [Parameter(Mandatory = $true)][string]$TestName,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds,
        [string[]]$ProtocolOptions = @()
    )

    $script:ClientIndex++
    $arguments = @(
        "run", "--rm", "--name", "$NamePrefix-client-$($script:ClientIndex)", "--network", $networkName, $tortureImage,
        "timeout", "-s", "KILL", "$TimeoutSeconds",
        "smbtorture", "//$serverAlias/share", "-U", "WORKGROUP/$userName%$password", "--option=torture:sharedelay=0"
    ) + $ProtocolOptions + @($TestName)
    $output = @(& docker @arguments 2>&1 | ForEach-Object { "$_" })
    $exitCode = $LASTEXITCODE
    return [pscustomobject]@{ Output = $output; TimedOut = ($exitCode -eq 137 -or $exitCode -eq 124); ExitCode = $exitCode }
}

function Get-ResultName {
    param([string]$Suite, [string]$Name)

    $trimmed = $Name.Trim()

    if ($trimmed.StartsWith($Suite + ".") -or $trimmed -eq $Suite) {
        return $trimmed
    }

    # A single subtest run directly (-Tests smb2.notify.rmdir1) reports only its own name (rmdir1).
    if ($Suite.Split(".").Count -ge 3 -and $Suite.EndsWith("." + $trimmed)) {
        return $Suite
    }

    return "$Suite.$trimmed"
}

function Add-Results {
    # Parses smbtorture's simple output; returns the name of a subtest that started and never reported.
    param(
        [Parameter(Mandatory = $true)][string]$Suite,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Output,
        [Parameter(Mandatory = $true)]$Results
    )

    $started = $null

    foreach ($line in $Output) {
        if ($line -match '^test: (.+?)\s*$') {
            $started = Get-ResultName -Suite $Suite -Name $Matches[1]
            continue
        }

        if ($line -match '^(success|failure|error|skip|xfail): (.+?)( \[.*)?$') {
            $name = Get-ResultName -Suite $Suite -Name $Matches[2]
            $Results.Add([pscustomobject]@{ Test = $name; Outcome = $Matches[1] })

            if ($name -eq $started) {
                $started = $null
            }
        }
    }

    return $started
}

function Invoke-Suite {
    param(
        [Parameter(Mandatory = $true)][string]$Suite,
        [Parameter(Mandatory = $true)][string]$LogDirectory,
        [Parameter(Mandatory = $true)]$Results,
        [string[]]$ProtocolOptions = @()
    )

    $run = Invoke-Torture -TestName $Suite -TimeoutSeconds $SuiteTimeoutSeconds -ProtocolOptions $ProtocolOptions
    $run.Output | Set-Content -Path (Join-Path $LogDirectory ($Suite + ".log"))
    $hung = Add-Results -Suite $Suite -Output $run.Output -Results $Results

    # A subtest that started and never reported means smbtorture hung (killed by the timeout) or crashed.
    if (-not $run.TimedOut -and $null -eq $hung) {
        return
    }

    if ($null -eq $hung) {
        $hung = "$Suite.(suite)"
    }

    $outcome = if ($run.TimedOut) { "timeout" } else { "crash" }
    $Results.Add([pscustomobject]@{ Test = $hung; Outcome = $outcome })
    Write-Host "smbtorture: $hung ended with $outcome (exit $($run.ExitCode)); running the rest of $Suite one subtest at a time."

    # Resume after the hung subtest: list the suite's subtests and run each remaining one under its own bound.
    $listed = @()

    foreach ($line in (& docker run --rm --name "$NamePrefix-list-$($script:ClientIndex)" $tortureImage smbtorture --list $Suite 2>&1 | ForEach-Object { "$_" })) {
        if ($line.StartsWith($Suite + ".")) {
            $listed += $line.Trim()
        }
    }

    $done = @{}

    foreach ($result in $Results) {
        $done[$result.Test] = $true
    }

    $index = 0

    foreach ($subtest in $listed) {
        $index++
        # "smb2.credits.x.x" lists nested suites; the result name smbtorture prints for them is "smb2.credits.x".
        $parts = $subtest.Substring($Suite.Length + 1).Split(".")
        $shortName = "$Suite.$($parts[0])"

        if ($done.ContainsKey($shortName) -or $done.ContainsKey($subtest)) {
            continue
        }

        $single = Invoke-Torture -TestName $subtest -TimeoutSeconds $SubtestTimeoutSeconds -ProtocolOptions $ProtocolOptions
        $single.Output | Set-Content -Path (Join-Path $LogDirectory ("$Suite.resume-$index.log"))
        $singleHung = Add-Results -Suite $Suite -Output $single.Output -Results $Results

        if ($single.TimedOut) {
            $Results.Add([pscustomobject]@{ Test = $(if ($null -eq $singleHung) { $shortName } else { $singleHung }); Outcome = "timeout" })
        }
        elseif ($null -ne $singleHung) {
            $Results.Add([pscustomobject]@{ Test = $singleHung; Outcome = "crash" })
        }
    }
}

function Compare-Results {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)]$Results,
        [Parameter(Mandatory = $true)]$Expected,
        [Parameter(Mandatory = $true)][string]$SummaryPath,
        [Parameter(Mandatory = $true)][string]$FileName
    )

    $counted = @()
    $excluded = 0

    foreach ($result in $Results) {
        if ($Expected.Exclusions.ContainsKey($result.Test)) {
            $excluded++
            continue
        }

        $counted += $result
    }

    $unexpectedFailures = @()
    $unexpectedSuccesses = @()
    $expectedFailed = 0

    foreach ($result in $counted) {
        $failed = $result.Outcome -eq "failure" -or $result.Outcome -eq "error" -or $result.Outcome -eq "timeout" -or $result.Outcome -eq "crash"

        if ($failed -and $Expected.Failures.ContainsKey($result.Test)) {
            $expectedFailed++
        }
        elseif ($failed) {
            $unexpectedFailures += "$($result.Test) ($($result.Outcome))"
        }

        if ($result.Outcome -eq "success" -and $Expected.Failures.ContainsKey($result.Test)) {
            $unexpectedSuccesses += $result.Test
        }
    }

    $seen = @{}

    foreach ($result in $Results) {
        $seen[$result.Test] = $true
    }

    $notRun = @($Expected.Failures.Keys | Where-Object { -not $seen.ContainsKey($_) } | Sort-Object)

    $summary = [pscustomobject]@{
        dialect = $Label
        total = $counted.Count
        passed = @($counted | Where-Object { $_.Outcome -eq "success" }).Count
        failed = @($counted | Where-Object { $_.Outcome -eq "failure" -or $_.Outcome -eq "error" -or $_.Outcome -eq "timeout" -or $_.Outcome -eq "crash" }).Count
        expected_failures = $expectedFailed
        timed_out = @($counted | Where-Object { $_.Outcome -eq "timeout" }).Count
        crashed = @($counted | Where-Object { $_.Outcome -eq "crash" }).Count
        skipped = @($counted | Where-Object { $_.Outcome -eq "skip" }).Count
        excluded_results = $excluded
        unexpected_failures = $unexpectedFailures
        unexpected_successes = $unexpectedSuccesses
        listed_but_not_run = $notRun
        results = $Results
    }
    $summary | ConvertTo-Json -Depth 4 | Set-Content -Path $SummaryPath
    Write-Host "smbtorture ${Label}: total $($summary.total), passed $($summary.passed), failed $($summary.failed) (expected $($summary.expected_failures), timed out $($summary.timed_out), crashed $($summary.crashed)), skipped $($summary.skipped), excluded $excluded"

    foreach ($name in $unexpectedFailures) {
        Write-Host "UNEXPECTED FAILURE [$Label]: $name"
    }

    foreach ($name in $unexpectedSuccesses) {
        Write-Host "UNEXPECTED SUCCESS [$Label] (remove from ${FileName}): $name"
    }

    foreach ($name in $notRun) {
        Write-Host "NOTE [$Label]: $name is listed in $FileName but reported no result."
    }

    return ($Results.Count -ne 0 -and $unexpectedFailures.Count -eq 0 -and $unexpectedSuccesses.Count -eq 0)
}

$dialectRuns = @()

if ($Dialect.Count -eq 0) {
    if ([string]::IsNullOrWhiteSpace($ExpectedFailuresPath)) {
        $ExpectedFailuresPath = Join-Path $PSScriptRoot "smbtorture/expected-failures.txt"
    }

    $dialectRuns += [pscustomobject]@{ Label = "default"; ProtocolOptions = @(); Tests = $Tests; ExpectedPath = $ExpectedFailuresPath; OutputDirectory = $OutputDirectory; Summary = (Join-Path $OutputDirectory "summary.json") }
}
else {
    $selectedTests = if ($PSBoundParameters.ContainsKey("Tests")) { $Tests } else { $ConformanceTests }

    foreach ($entry in (Resolve-OpenCifsConformanceDialects -Dialects $Dialect)) {
        $expectedPath = if ([string]::IsNullOrWhiteSpace($ExpectedFailuresPath)) { Join-Path $PSScriptRoot "smbtorture/expected-failures-$($entry.Samba).txt" } else { $ExpectedFailuresPath }
        $dialectOutput = Join-Path $OutputDirectory $entry.Samba
        New-Item -ItemType Directory -Force -Path $dialectOutput | Out-Null
        $dialectRuns += [pscustomobject]@{
            Label = $entry.Samba
            ProtocolOptions = @("--option=client min protocol=$($entry.Samba)", "--option=client max protocol=$($entry.Samba)")
            Tests = $selectedTests
            ExpectedPath = $expectedPath
            OutputDirectory = $dialectOutput
            Summary = (Join-Path $dialectOutput "summary.json")
        }
    }
}

$allPassed = $true
$totals = @()

try {
    Remove-OpenCifsConformanceDockerObjects -Prefix $NamePrefix -NetworkName $networkName
    Build-OpenCifsConformanceServerImage -RepositoryRoot $repositoryRoot -ImageName $serverImage -OutputDirectory $OutputDirectory -Configuration $Configuration -Framework $Framework
    & docker build -t $tortureImage --build-arg "DEBIAN_RELEASE=$SambaRelease" (Join-Path $PSScriptRoot "docker/smbtorture") | Out-Host
    Assert-OpenCifsConformanceExitCode "Building the smbtorture image failed."
    & docker network create $networkName | Out-Null
    Assert-OpenCifsConformanceExitCode "Creating the Docker network failed."

    foreach ($run in $dialectRuns) {
        $expected = Read-ExpectedFailures -Path $run.ExpectedPath
        $results = [System.Collections.Generic.List[object]]::new()

        # A fresh server per dialect: no state from an earlier dialect's tests carries over. smb2.credits expects a
        # server that grants thousands of credits ([MS-SMB2] 3.3.1.2 leaves the number to the server), so the
        # harness raises the sample host's limit from its default of 64. smb2.session.reauth2 re-authenticates as
        # anonymous, an optional server setting ([MS-NLMP] 3.2.5.1.2) that smbd's test configuration allows, so the
        # harness turns it on too.
        & docker rm -f $serverContainer 2>$null | Out-Null
        Start-OpenCifsConformanceServer -ContainerName $serverContainer -NetworkName $networkName -Alias $serverAlias -ImageName $serverImage `
            -ServerArguments @("--require-signing", "false", "--require-encryption-for-smb3", "false", "--maximum-credits", "8192", "--allow-anonymous", "true")

        try {
            foreach ($test in $run.Tests) {
                if ($expected.Exclusions.ContainsKey($test)) {
                    Write-Host "smbtorture $($run.Label): $test excluded ($($expected.Exclusions[$test]))"
                    continue
                }

                Invoke-Suite -Suite $test -LogDirectory $run.OutputDirectory -Results $results -ProtocolOptions $run.ProtocolOptions
            }
        }
        finally {
            & docker logs $serverContainer 2>&1 | ForEach-Object { "$_" } | Out-File -FilePath (Join-Path $run.OutputDirectory "server.log") -Encoding utf8
        }

        $passed = Compare-Results -Label $run.Label -Results $results -Expected $expected -SummaryPath $run.Summary -FileName (Split-Path -Leaf $run.ExpectedPath)
        $totals += (Get-Content -Path $run.Summary -Raw | ConvertFrom-Json | Select-Object dialect, total, passed, failed, expected_failures, timed_out, crashed, skipped, excluded_results)

        if (-not $passed) {
            $allPassed = $false
        }
    }
}
finally {
    Remove-OpenCifsConformanceDockerObjects -Prefix $NamePrefix -NetworkName $networkName

    if (-not $KeepImages) {
        & docker rmi -f $serverImage $tortureImage 2>$null | Out-Null
    }
}

if ($dialectRuns.Count -gt 1) {
    $totals | ConvertTo-Json -Depth 3 | Set-Content -Path (Join-Path $OutputDirectory "totals.json")
    $totals | Format-Table -AutoSize | Out-Host
}

if (-not $allPassed) {
    exit 1
}

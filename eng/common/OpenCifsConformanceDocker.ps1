# Shared helpers for the Docker conformance lanes (eng/run-smbtorture.ps1 -Dialect, eng/run-samba-interop.ps1
# -Conformance, eng/run-linux-cifs-interop.ps1 -Conformance). Dot-source this file.
#
# Every lane runs Sample.OpenCifsServer in a Linux container on a private Docker network and the peer (smbtorture,
# smbclient, mount.cifs) in another container on the same network, so no host port is published and the lanes work the
# same on Docker Desktop and on a GitHub-hosted Ubuntu runner.

# Samba protocol names, the sample server's dialect names and mount.cifs vers= values, per dialect.
$script:OpenCifsConformanceDialects = [ordered]@{
    "SMB2_02" = [pscustomobject]@{ Samba = "SMB2_02"; Server = "Smb2002"; Mount = "2.0"; Label = "SMB 2.0.2"; IsSmb3 = $false; IsSmb21OrLater = $false }
    "SMB2_10" = [pscustomobject]@{ Samba = "SMB2_10"; Server = "Smb21"; Mount = "2.1"; Label = "SMB 2.1"; IsSmb3 = $false; IsSmb21OrLater = $true }
    "SMB3_00" = [pscustomobject]@{ Samba = "SMB3_00"; Server = "Smb30"; Mount = "3.0"; Label = "SMB 3.0"; IsSmb3 = $true; IsSmb21OrLater = $true }
    "SMB3_02" = [pscustomobject]@{ Samba = "SMB3_02"; Server = "Smb302"; Mount = "3.02"; Label = "SMB 3.0.2"; IsSmb3 = $true; IsSmb21OrLater = $true }
    "SMB3_11" = [pscustomobject]@{ Samba = "SMB3_11"; Server = "Smb311"; Mount = "3.1.1"; Label = "SMB 3.1.1"; IsSmb3 = $true; IsSmb21OrLater = $true }
}

function Resolve-OpenCifsConformanceDialects {
    # Accepts Samba names (SMB3_11), sample-server names (Smb311), mount.cifs versions (3.1.1) and "all".
    param([Parameter(Mandatory = $true)][string[]]$Dialects)

    $resolved = [System.Collections.Generic.List[object]]::new()

    foreach ($item in $Dialects) {
        foreach ($name in ($item -split ",")) {
            $trimmed = $name.Trim()

            if ($trimmed.Length -eq 0) {
                continue
            }

            if ($trimmed -ieq "all") {
                foreach ($value in $script:OpenCifsConformanceDialects.Values) {
                    $resolved.Add($value)
                }

                continue
            }

            $match = $null

            foreach ($value in $script:OpenCifsConformanceDialects.Values) {
                if ($value.Samba -ieq $trimmed -or $value.Server -ieq $trimmed -or $value.Mount -ieq $trimmed) {
                    $match = $value
                }
            }

            if ($null -eq $match) {
                throw "Unknown dialect '$trimmed'. Use SMB2_02, SMB2_10, SMB3_00, SMB3_02, SMB3_11 or all."
            }

            $resolved.Add($match)
        }
    }

    return $resolved.ToArray()
}

function Assert-OpenCifsConformanceExitCode {
    param([Parameter(Mandatory = $true)][string]$Message)

    if ($LASTEXITCODE -ne 0) {
        throw $Message
    }
}

function Build-OpenCifsConformanceServerImage {
    # Publishes Sample.OpenCifsServer and builds an image that runs it.
    param(
        [Parameter(Mandatory = $true)][string]$RepositoryRoot,
        [Parameter(Mandatory = $true)][string]$ImageName,
        [Parameter(Mandatory = $true)][string]$OutputDirectory,
        [string]$Configuration = "Release",
        [string]$Framework = "net10.0"
    )

    New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
    $publishDirectory = Join-Path $OutputDirectory "sample-server"
    & dotnet publish (Join-Path $RepositoryRoot "src/Sample.OpenCifsServer/Sample.OpenCifsServer.csproj") -c $Configuration -f $Framework -o $publishDirectory -p:NuGetAudit=false | Out-Host
    Assert-OpenCifsConformanceExitCode "Publishing Sample.OpenCifsServer failed."

    $serverDockerfile = Join-Path $OutputDirectory "Dockerfile.server"
    Set-Content -Path $serverDockerfile -Value @(
        "FROM mcr.microsoft.com/dotnet/runtime:10.0",
        "COPY sample-server/ /app/",
        "WORKDIR /app",
        "ENTRYPOINT [""dotnet"", ""/app/Sample.OpenCifsServer.dll""]"
    )
    & docker build -t $ImageName -f $serverDockerfile $OutputDirectory | Out-Host
    Assert-OpenCifsConformanceExitCode "Building the server image failed."
}

function Start-OpenCifsConformanceServer {
    # Starts the in-memory sample server on port 445 of a private network, reachable as $Alias. Extra arguments
    # (for example --require-signing true) are appended to the sample server's command line.
    param(
        [Parameter(Mandatory = $true)][string]$ContainerName,
        [Parameter(Mandatory = $true)][string]$NetworkName,
        [Parameter(Mandatory = $true)][string]$Alias,
        [Parameter(Mandatory = $true)][string]$ImageName,
        [string[]]$ServerArguments = @()
    )

    $arguments = @(
        "run", "-d", "--name", $ContainerName, "--network", $NetworkName, "--network-alias", $Alias, $ImageName,
        "--config", "/app/conformance.json", "--share-storage", "in-memory", "--share-name", "share",
        "--bind-address", "0.0.0.0", "--bind-port", "445",
        "--account-username", "alice", "--account-domain", "WORKGROUP", "--account-password", "Password123!"
    ) + $ServerArguments

    & docker @arguments | Out-Null
    Assert-OpenCifsConformanceExitCode "Starting the server container $ContainerName failed."

    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $logs = (& docker logs $ContainerName 2>&1 | ForEach-Object { "$_" }) -join "`n"

        if ($logs -match "(?i)listening|started|ready") {
            return
        }

        $state = (& docker inspect -f "{{.State.Running}}" $ContainerName 2>$null)

        if ($state -ne "true") {
            throw "The server container $ContainerName exited: $logs"
        }

        Start-Sleep -Milliseconds 500
    }

    # The banner wording is not a contract; give the listener a moment and continue.
    Start-Sleep -Seconds 2
}

function Remove-OpenCifsConformanceDockerObjects {
    # Removes every container whose name starts with "$Prefix-" and the named network.
    param(
        [Parameter(Mandatory = $true)][string]$Prefix,
        [string]$NetworkName = ""
    )

    $containers = @(& docker ps -aq --filter "name=^$Prefix-" 2>$null)

    foreach ($container in $containers) {
        if (-not [string]::IsNullOrWhiteSpace($container)) {
            & docker rm -f $container 2>$null | Out-Null
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($NetworkName)) {
        & docker network rm $NetworkName 2>$null | Out-Null
    }

    $global:LASTEXITCODE = 0
}

# Lane variants: plain (defaults), sign (signing required on both ends), seal (encryption required on both ends;
# SMB 3.x only). Each lane gets a fresh server whose requirements match the variant, so a client that silently drops
# signing or encryption fails the lane instead of passing it.
function Get-OpenCifsConformanceVariantServerArguments {
    param([Parameter(Mandatory = $true)][string]$Variant)

    switch ($Variant) {
        "plain" { return @("--require-signing", "false", "--require-encryption-for-smb3", "false") }
        "sign" { return @("--require-signing", "true", "--require-encryption-for-smb3", "false") }
        "seal" { return @("--require-signing", "false", "--require-encryption-for-smb3", "true") }
        default { throw "Unknown lane variant '$Variant'. Use plain, sign or seal." }
    }
}

# Linux kernel messages that mean the kernel refused the mount options before sending any SMB traffic.
$script:OpenCifsKernelRefusalPatterns = @(
    "mount not permitted when legacy dialects disabled",
    "Unknown parameter",
    "bad option",
    "unknown mount option",
    "not supported in this kernel",
    "Kernel not built with"
)

$script:OpenCifsSmbclientLaneScript = @'
set -euo pipefail
# Arguments: lane name, payload length, then smbclient options (one per argument).
lane="$1"; length="$2"; shift 2
dir="conf-$lane"
smb() { smbclient //opencifs/share -U 'WORKGROUP/alice%Password123!' "$@"; }
printf 'hello from smbclient lane %s\n' "$lane" > /tmp/small.txt
head -c "$length" /dev/urandom > /tmp/large.bin
step() { echo "== $1"; }
# The share root is the volume root, so an empty root lists no "." and ".." ([MS-FSA] 2.1.5.6.3) and smbclient's ls
# reports NT_STATUS_NO_SUCH_FILE; every listing below is taken after the root holds the lane's directory.
step connect-mkdir-ls
smb "$@" -c "mkdir $dir; ls" 2>&1 | tee /tmp/ls0.txt
grep -q " $dir " /tmp/ls0.txt
step put-get
smb "$@" -c "cd $dir; mkdir nested; put /tmp/small.txt small.txt; put /tmp/large.bin large.bin; get small.txt /tmp/small.back; get large.bin /tmp/large.back"
cmp /tmp/small.txt /tmp/small.back
cmp /tmp/large.bin /tmp/large.back
step rename
smb "$@" -c "cd $dir; rename small.txt renamed.txt; ls" 2>&1 | tee /tmp/ls1.txt
grep -q ' renamed.txt ' /tmp/ls1.txt
if grep -q ' small.txt ' /tmp/ls1.txt; then echo 'small.txt still listed after rename' >&2; exit 21; fi
grep -q ' nested ' /tmp/ls1.txt
smb "$@" -c "cd $dir; get renamed.txt /tmp/renamed.back"
cmp /tmp/small.txt /tmp/renamed.back
step rmdir-non-empty
if smb "$@" -c "rmdir $dir" > /tmp/rmdir.txt 2>&1 && ! grep -q NT_STATUS /tmp/rmdir.txt; then echo 'non-empty rmdir succeeded' >&2; exit 22; fi
grep -q 'NT_STATUS_DIRECTORY_NOT_EMPTY' /tmp/rmdir.txt
step rm-rmdir
smb "$@" -c "cd $dir; rm renamed.txt; rm large.bin; rmdir nested; cd ..; rmdir $dir"
smb "$@" -c 'ls' > /tmp/ls2.txt 2>&1 || grep -q NT_STATUS_NO_SUCH_FILE /tmp/ls2.txt
cat /tmp/ls2.txt
if grep -q " $dir " /tmp/ls2.txt; then echo "$dir still listed after rmdir" >&2; exit 23; fi
echo OCIFS_LANE_OK
'@

$script:OpenCifsMountLaneScript = @'
set -uo pipefail
# Arguments: lane name, payload length, mount options.
lane="$1"; length="$2"; options="$3"
mkdir -p /mnt/opencifs
if ! out=$(mount -t cifs //opencifs/share /mnt/opencifs -o "$options" 2>&1); then
  echo "MOUNT_FAILED: $out"
  dmesg 2>/dev/null | grep -E 'CIFS|cifs|vers=' | tail -n 8 | sed 's/^/DMESG: /'
  exit 42
fi
set -e
trap 'umount /mnt/opencifs 2>/dev/null || true' EXIT
grep ' /mnt/opencifs ' /proc/mounts | sed 's/^/MOUNTED: /'
root="/mnt/opencifs/conf-$lane"
step() { echo "== $1"; }
step mkdir-write-read
mkdir "$root"
mkdir "$root/nested"
printf 'hello from mount.cifs lane %s\n' "$lane" > /tmp/small.txt
head -c "$length" /dev/urandom > /tmp/large.bin
cp /tmp/small.txt "$root/small.txt"
cp /tmp/large.bin "$root/large.bin"
sync
cmp /tmp/small.txt "$root/small.txt"
cmp /tmp/large.bin "$root/large.bin"
step stat
test "$(stat -c %s "$root/large.bin")" = "$length"
test -d "$root/nested"
step rename
mv "$root/small.txt" "$root/renamed.txt"
test ! -e "$root/small.txt"
cmp /tmp/small.txt "$root/renamed.txt"
ls -la "$root" | grep -q renamed.txt
step rmdir-non-empty
if rmdir "$root" 2>/dev/null; then echo 'non-empty rmdir succeeded' >&2; exit 22; fi
step delete
rm "$root/renamed.txt" "$root/large.bin"
rmdir "$root/nested"
rmdir "$root"
test ! -e "$root"
step umount
trap - EXIT
umount /mnt/opencifs
echo OCIFS_LANE_OK
'@

function Invoke-OpenCifsConformanceLanes {
    # Runs smbclient or mount.cifs lanes against the in-memory sample server, one fresh server per lane, and writes
    # <OutputDirectory>/<tool>-lanes.json. Returns the lane results (outcome passed, failed or skipped, with reason).
    param(
        [Parameter(Mandatory = $true)][ValidateSet("smbclient", "mount")][string]$Tool,
        [Parameter(Mandatory = $true)][string]$RepositoryRoot,
        [Parameter(Mandatory = $true)][string[]]$Dialects,
        [Parameter(Mandatory = $true)][string[]]$Variants,
        [Parameter(Mandatory = $true)][string]$NamePrefix,
        [Parameter(Mandatory = $true)][string]$OutputDirectory,
        [Parameter(Mandatory = $true)][string]$ClientImage,
        [Parameter(Mandatory = $true)][string]$ClientDockerContext,
        [string]$Configuration = "Release",
        [string]$Framework = "net10.0",
        [int]$LargePayloadLength = 200000,
        [int]$LaneTimeoutSeconds = 180,
        [switch]$NoBuild,
        [switch]$KeepImages
    )

    $NamePrefix = $NamePrefix.ToLowerInvariant()
    $ClientImage = $ClientImage.ToLowerInvariant()
    $serverImage = "$NamePrefix-server:1"
    $networkName = "$NamePrefix-net"
    $serverContainer = "$NamePrefix-server"
    $results = [System.Collections.Generic.List[object]]::new()
    New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
    $resolved = Resolve-OpenCifsConformanceDialects -Dialects $Dialects

    try {
        Remove-OpenCifsConformanceDockerObjects -Prefix $NamePrefix -NetworkName $networkName

        if (-not $NoBuild) {
            Build-OpenCifsConformanceServerImage -RepositoryRoot $RepositoryRoot -ImageName $serverImage -OutputDirectory $OutputDirectory -Configuration $Configuration -Framework $Framework
            & docker build -t $ClientImage $ClientDockerContext | Out-Host
            Assert-OpenCifsConformanceExitCode "Building the $Tool image failed."
        }

        & docker network create $networkName | Out-Null
        Assert-OpenCifsConformanceExitCode "Creating the Docker network failed."
        $kernel = ""

        if ($Tool -eq "mount") {
            $kernel = ((& docker run --rm --name "$NamePrefix-uname" $ClientImage uname -r 2>&1) -join " ").Trim()
        }

        foreach ($dialect in $resolved) {
            foreach ($variant in $Variants) {
                $lane = "$($dialect.Samba)-$variant".ToLowerInvariant()
                $laneDirectory = Join-Path $OutputDirectory "$Tool-$lane"
                New-Item -ItemType Directory -Force -Path $laneDirectory | Out-Null

                if ($variant -eq "seal" -and -not $dialect.IsSmb3) {
                    $results.Add([pscustomobject]@{ tool = $Tool; dialect = $dialect.Samba; variant = $variant; outcome = "not-applicable"; reason = "Encryption needs the SMB 3.x dialect family ([MS-SMB2] 3.3.4.1.4)." })
                    continue
                }

                & docker rm -f $serverContainer 2>$null | Out-Null
                Start-OpenCifsConformanceServer -ContainerName $serverContainer -NetworkName $networkName -Alias "opencifs" -ImageName $serverImage `
                    -ServerArguments (Get-OpenCifsConformanceVariantServerArguments -Variant $variant)

                if ($Tool -eq "smbclient") {
                    $clientOptions = @("--option=client min protocol=$($dialect.Samba)", "--option=client max protocol=$($dialect.Samba)")

                    if ($variant -eq "sign") {
                        $clientOptions += "--option=client signing=required"
                    }

                    if ($variant -eq "seal") {
                        $clientOptions += "--option=client smb encrypt=required"
                    }

                    $arguments = @("run", "--rm", "--name", "$NamePrefix-client-$lane", "--network", $networkName, $ClientImage,
                        "timeout", "-s", "KILL", "$LaneTimeoutSeconds", "bash", "-c", $script:OpenCifsSmbclientLaneScript, "lane", $lane, "$LargePayloadLength") + $clientOptions
                    $detail = "smbclient " + ($clientOptions -join " ")
                }
                else {
                    $mountOptions = "username=alice,password=Password123!,domain=WORKGROUP,vers=$($dialect.Mount),sec=ntlmssp,noserverino,cache=none"

                    if ($variant -eq "sign") {
                        $mountOptions += ",sign"
                    }

                    if ($variant -eq "seal") {
                        $mountOptions += ",seal"
                    }

                    $arguments = @("run", "--rm", "--privileged", "--name", "$NamePrefix-client-$lane", "--network", $networkName, $ClientImage,
                        "timeout", "-s", "KILL", "$LaneTimeoutSeconds", "bash", "-c", $script:OpenCifsMountLaneScript, "lane", $lane, "$LargePayloadLength", $mountOptions)
                    $detail = "mount -t cifs -o " + ($mountOptions -replace "password=[^,]*", "password=***")
                }

                $output = @(& docker @arguments 2>&1 | ForEach-Object { "$_" })
                $exitCode = $LASTEXITCODE
                $output | Set-Content -Path (Join-Path $laneDirectory "client.log")
                $serverLog = @(& docker logs $serverContainer 2>&1 | ForEach-Object { "$_" })
                $serverLog | Set-Content -Path (Join-Path $laneDirectory "server.log")
                $joined = $output -join "`n"
                $outcome = "failed"
                $reason = ""

                if ($exitCode -eq 0 -and $joined.Contains("OCIFS_LANE_OK")) {
                    $outcome = "passed"
                }
                elseif ($exitCode -eq 137 -or $exitCode -eq 124) {
                    $reason = "Timed out after $LaneTimeoutSeconds seconds."
                }
                elseif ($Tool -eq "mount" -and $exitCode -eq 42) {
                    $sawTraffic = ($serverLog -join "`n") -match "command=Negotiate"
                    $refusal = $null

                    foreach ($line in $output) {
                        foreach ($pattern in $script:OpenCifsKernelRefusalPatterns) {
                            if ($line.StartsWith("DMESG: ") -and $line.IndexOf($pattern, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                                $refusal = ($line.Substring(7) -replace '^\[[^\]]*\]\s*', '').Trim()
                            }
                        }
                    }

                    if (-not $sawTraffic -and $null -ne $refusal) {
                        $outcome = "skipped"
                        $reason = "Linux kernel $kernel refused the mount before any SMB traffic: $refusal"
                    }
                    else {
                        $reason = ($output | Where-Object { $_.StartsWith("MOUNT_FAILED") -or $_.StartsWith("DMESG") }) -join " | "
                    }
                }
                else {
                    $reason = "Exit $exitCode; last output: " + (($output | Select-Object -Last 6) -join " | ")
                }

                $results.Add([pscustomobject]@{ tool = $Tool; dialect = $dialect.Samba; variant = $variant; outcome = $outcome; reason = $reason; command = $detail; kernel = $kernel })
                Write-Host ("{0} {1} {2}: {3} {4}" -f $Tool, $dialect.Samba, $variant, $outcome, $reason)
            }
        }
    }
    finally {
        Remove-OpenCifsConformanceDockerObjects -Prefix $NamePrefix -NetworkName $networkName

        if (-not $KeepImages) {
            & docker rmi -f $serverImage $ClientImage 2>$null | Out-Null
            $global:LASTEXITCODE = 0
        }
    }

    $results | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $OutputDirectory "$Tool-lanes.json")
    return $results.ToArray()
}

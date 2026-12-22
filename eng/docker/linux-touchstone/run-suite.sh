#!/usr/bin/env bash
# Runs inside the ocifs Linux Touchstone container. The repository is mounted read-only at /repo and copied (without
# bin/obj) so the host checkout is never written. The suite runs once as root and once as an unprivileged account,
# each with its own temporary directory. Results land in /out/<account>.json and /out/<account>.txt.
set -euo pipefail
framework="${OCIFS_FRAMEWORK:-net10.0}"
extra_args="${OCIFS_TOUCHSTONE_ARGS:-}"
mkdir -p /work/repo
(cd /repo && tar --exclude='./src/*/bin' --exclude='./src/*/obj' --exclude='./.git' -cf - .) | (cd /work/repo && tar -xf -)
cd /work/repo/src
dotnet restore Test.Automated/Test.Automated.csproj -p:NuGetAudit=false
dotnet build --no-restore Test.Automated/Test.Automated.csproj -f "$framework" -p:NuGetAudit=false -clp:NoSummary -v q
# The suite finds the repository root by src/OpenCIFS.sln next to a .git entry; the copy leaves .git out (and the
# build reads git metadata, so the marker is added only after it).
touch /work/repo/.git
chown -R touchstone /work
chmod -R a+rX "${NUGET_PACKAGES:-/root/.nuget/packages}" 2>/dev/null || true

run_as() {
    local account="$1"
    local tmp="/tmp/ocifs-$account"
    local home="/home/$account"

    if [ "$account" = "root" ]; then
        home="/root"
    fi

    mkdir -p "$tmp"
    chown "$account" "$tmp"
    local command="cd /work/repo/src && TMPDIR=$tmp HOME=$home DOTNET_CLI_HOME=$home dotnet run --no-build --project Test.Automated -f $framework -- --case-timeout 180 --no-color --results /out/$account.json $extra_args > /out/$account.txt 2>&1"

    if [ "$account" = "root" ]; then
        bash -c "$command" || true
    else
        su "$account" -s /bin/bash -c "$command" || true
    fi

    grep '^Total' "/out/$account.txt" || tail -20 "/out/$account.txt"
}

run_as root
run_as touchstone

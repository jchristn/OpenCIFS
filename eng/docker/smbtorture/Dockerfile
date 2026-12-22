# smbtorture (from the Debian samba-testsuite package) for running Samba's SMB2 torture tests against an OpenCIFS
# server in another container (eng/run-smbtorture.ps1, the Interop-Smbtorture Touchstone suite).
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends samba-testsuite \
    && rm -rf /var/lib/apt/lists/*

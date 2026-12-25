# smbtorture (from the Debian samba-testsuite package) for running Samba's SMB2 torture tests against an OpenCIFS
# server in another container (eng/run-smbtorture.ps1, the Interop-Smbtorture Touchstone suite).
# DEBIAN_RELEASE picks the Samba release: bookworm has Samba 4.17; trixie has Samba 4.22, the first with the
# smb2.dirlease suite and the later smb2.lease subtests (eng/run-smbtorture.ps1 -SambaRelease trixie).
ARG DEBIAN_RELEASE=bookworm
FROM debian:${DEBIAN_RELEASE}-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends samba-testsuite \
    && rm -rf /var/lib/apt/lists/*

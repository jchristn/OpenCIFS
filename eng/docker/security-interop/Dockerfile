# Peer image for the Security-DockerInterop suite (src/Test.Shared/Security/SecurityDockerInteropSuiteBuilder.cs):
# smbclient and mount.cifs as SMB 3.1.1 clients of OpenCIFS, Python smbprotocol for eng/real-client-smoke.py, and
# smbd as an SMB 3.1.1 server for OpenCIFS.Client. Built and tagged ocifs-sec-peer by the suite.
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends samba smbclient cifs-utils python3 python3-pip ca-certificates \
    && python3 -m pip install --no-cache-dir --break-system-packages smbprotocol==1.16.1 \
    && rm -rf /var/lib/apt/lists/*

COPY start-security-samba.sh /usr/local/bin/start-security-samba.sh

RUN chmod +x /usr/local/bin/start-security-samba.sh

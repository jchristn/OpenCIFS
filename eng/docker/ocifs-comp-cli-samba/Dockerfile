# Samba smbd peer for the OpenCIFS.Client compliance lanes (src/Test.Shared/Compliance/Client/ComplianceClientSambaPeer.cs).
# One container per case, pinned to one dialect with server min protocol = server max protocol. Built and tagged
# ocifs-comp-cli-samba:1 by the cases.
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends samba \
    && rm -rf /var/lib/apt/lists/*

COPY start-samba.sh /usr/local/bin/start-samba.sh

RUN chmod +x /usr/local/bin/start-samba.sh

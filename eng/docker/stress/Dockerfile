# Peer image for the Interop-StressDocker suite (src/Test.Shared/Server/Stress/StressDockerInteropSuite.cs):
# smbclient and mount.cifs as concurrent clients of OpenCIFS, plus fsx and fsstress from xfstests, which the suite
# runs against a mount.cifs mount for a data-integrity check. Built and tagged ocifs-hard-stress-peer by the suite.
FROM debian:bookworm-slim

ARG XFSTESTS_REF=v2024.12.22

RUN apt-get update \
    && apt-get install -y --no-install-recommends smbclient cifs-utils python3 ca-certificates coreutils procps \
       git build-essential autoconf automake libtool pkg-config gettext \
       xfslibs-dev uuid-dev libattr1-dev libacl1-dev libaio-dev libgdbm-dev liburing-dev \
    && git clone --depth 1 --branch "$XFSTESTS_REF" https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git /opt/xfstests \
    && cd /opt/xfstests \
    && make configure \
    && ./configure \
    && make -C lib \
    && make -C ltp fsx fsstress \
    && install -m 0755 ltp/fsx ltp/fsstress /usr/local/bin/ \
    && cd / && rm -rf /opt/xfstests \
    && apt-get purge -y git build-essential autoconf automake libtool pkg-config \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

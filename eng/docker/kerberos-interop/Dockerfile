# Peer image for the Kerberos interop suite (src/Test.Shared/Security/Kerberos/KerberosDockerInteropSuite.cs).
# One container runs an MIT KDC for the OPENCIFS.TEST realm and the Kerberos clients that use it: kinit, smbclient
# --use-kerberos=required, and mount.cifs sec=krb5 (cifs.upcall). The layout follows the OpenNFS KDC fixture
# (scripts/interop/kerberos in OpenNFS): kdb5_util create, addprinc, ktadd. Built and tagged by the suite.
FROM debian:bookworm-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        krb5-kdc krb5-admin-server krb5-user smbclient cifs-utils keyutils ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY krb5.conf /etc/krb5.conf
COPY kdc.conf /etc/krb5kdc/kdc.conf
COPY start-kdc.sh /usr/local/bin/start-kdc.sh
COPY cifs.spnego.conf /etc/request-key.d/cifs.spnego.conf

RUN chmod +x /usr/local/bin/start-kdc.sh

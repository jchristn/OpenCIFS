#!/bin/bash
# Create the OPENCIFS.TEST realm and its users; create cifs/<SERVICE_HOST> with every AES key, and for each AES
# encryption type a principal cifs/<type>.<SERVICE_HOST> holding only a key of that type, so a client picks the ticket
# encryption type by the host name it connects to; export every service key to /out/service.keytab; then run the KDC
# in the foreground.
#   SERVICE_HOST   host name of the OpenCIFS server as clients address it (default opencifs.test)
#   USER_PASSWORD  password of alice@OPENCIFS.TEST and bob@OPENCIFS.TEST (default alice-password)
set -euo pipefail

REALM="OPENCIFS.TEST"
SERVICE_HOST="${SERVICE_HOST:-opencifs.test}"
USER_PASSWORD="${USER_PASSWORD:-alice-password}"
SERVICE_ENCTYPES="${SERVICE_ENCTYPES:-aes256-cts-hmac-sha1-96:normal,aes128-cts-hmac-sha1-96:normal,aes256-cts-hmac-sha384-192:normal,aes128-cts-hmac-sha256-128:normal}"

mkdir -p /out /var/lib/krb5kdc
kdb5_util create -s -P opencifs-master-password -r "${REALM}" >/dev/null
kadmin.local -q "addprinc -pw ${USER_PASSWORD} alice@${REALM}" >/dev/null
kadmin.local -q "addprinc -pw ${USER_PASSWORD} bob@${REALM}" >/dev/null
kadmin.local -q "addprinc -randkey -e ${SERVICE_ENCTYPES} cifs/${SERVICE_HOST}@${REALM}" >/dev/null
kadmin.local -q "ktadd -k /out/service.keytab -norandkey cifs/${SERVICE_HOST}@${REALM}" >/dev/null

for enctype in aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96 aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128; do
    kadmin.local -q "addprinc -randkey -e ${enctype}:normal cifs/${enctype}.${SERVICE_HOST}@${REALM}" >/dev/null
    kadmin.local -q "ktadd -k /out/service.keytab -norandkey cifs/${enctype}.${SERVICE_HOST}@${REALM}" >/dev/null
done

chmod 644 /out/service.keytab
touch /out/ready
exec /usr/sbin/krb5kdc -n

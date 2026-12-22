#!/bin/bash
# Start smbd as an SMB 3.1.1-only server. SAMBA_EXTRA_GLOBAL holds extra [global] lines, separated by ';'.
set -eu

username="${SAMBA_USERNAME:-alice}"
password="${SAMBA_PASSWORD:-Password123!}"
workgroup="${SAMBA_WORKGROUP:-WORKGROUP}"
extra_global="${SAMBA_EXTRA_GLOBAL:-}"

mkdir -p /run/samba /srv/share

if ! id -u "${username}" >/dev/null 2>&1; then
    useradd -M -s /usr/sbin/nologin "${username}"
fi

chown -R "${username}:${username}" /srv/share
(echo "${password}"; echo "${password}") | smbpasswd -a -s "${username}" >/dev/null

{
    echo "[global]"
    echo "    workgroup = ${workgroup}"
    echo "    security = user"
    echo "    map to guest = Never"
    echo "    ntlm auth = ntlmv2-only"
    echo "    server min protocol = SMB3_11"
    echo "    server max protocol = SMB3_11"
    echo "    server signing = mandatory"
    echo "    smb ports = 445"
    echo "    load printers = no"
    echo "    printing = bsd"
    echo "    printcap name = /dev/null"
    echo "    disable spoolss = yes"
    IFS=';' read -ra lines <<< "${extra_global}"
    for line in "${lines[@]}"; do
        if [ -n "${line}" ]; then
            echo "    ${line}"
        fi
    done
    echo ""
    echo "[share]"
    echo "    path = /srv/share"
    echo "    read only = no"
    echo "    guest ok = no"
    echo "    valid users = ${username}"
    echo "    force user = ${username}"
} > /etc/samba/smb.conf

testparm -s /etc/samba/smb.conf >/dev/null
exec smbd --foreground --no-process-group --debug-stdout --configfile=/etc/samba/smb.conf

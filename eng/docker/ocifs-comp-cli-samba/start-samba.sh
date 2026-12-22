#!/bin/bash
# Start smbd pinned to one SMB dialect for the OpenCIFS.Client compliance lanes.
# SAMBA_PROTOCOL is a Samba protocol name (SMB2_02, SMB2_10, SMB3_00, SMB3_02, SMB3_11); SAMBA_ENCRYPT is off or required.
set -eu

username="${SAMBA_USERNAME:-alice}"
password="${SAMBA_PASSWORD:-Password123!}"
workgroup="${SAMBA_WORKGROUP:-WORKGROUP}"
protocol="${SAMBA_PROTOCOL:-SMB3_11}"
encrypt="${SAMBA_ENCRYPT:-off}"

mkdir -p /run/samba /srv/share

if ! id -u "${username}" >/dev/null 2>&1; then
    useradd -M -s /usr/sbin/nologin "${username}"
fi

chown -R "${username}:${username}" /srv/share
(echo "${password}"; echo "${password}") | smbpasswd -a -s "${username}" >/dev/null

cat > /etc/samba/smb.conf <<CONF
[global]
    workgroup = ${workgroup}
    security = user
    map to guest = Never
    ntlm auth = ntlmv2-only
    server min protocol = ${protocol}
    server max protocol = ${protocol}
    server signing = mandatory
    server smb encrypt = ${encrypt}
    smb ports = 445
    load printers = no
    printing = bsd
    printcap name = /dev/null
    disable spoolss = yes
    kernel oplocks = no
    kernel share modes = no
    posix locking = no
    smb2 leases = yes
    durable handles = yes

[share]
    path = /srv/share
    read only = no
    guest ok = no
    valid users = ${username}
    force user = ${username}
CONF

testparm -s /etc/samba/smb.conf >/dev/null
exec smbd --foreground --no-process-group --debug-stdout --configfile=/etc/samba/smb.conf

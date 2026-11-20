#!/bin/sh
set -eu
umask 077
mkdir -p /tmp/ldap-db
slapadd -f /fixture/slapd.conf -l /fixture/directory.ldif >/dev/null
exec slapd -f /fixture/slapd.conf -h ldaps://0.0.0.0:1636/ -d 0

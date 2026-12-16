#!/bin/sh
set -eu
umask 077

SHARED=/shared/pubkeys
WAIT=120

i=0
while ! ls "$SHARED"/*.pub >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge "$WAIT" ]; then
        echo "no client public key in $SHARED after ${WAIT}s; continuing with password auth" >&2
        exit 0
    fi
    sleep 1
done

keys=$(cat "$SHARED"/*.pub)
[ -z "$keys" ] && exit 0

mkdir -p /root/.ssh /home/lab/.ssh /etc/dropbear /etc/russh
chmod 700 /root/.ssh /home/lab/.ssh

printf '%s\n' "$keys" > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys

printf '%s\n' "$keys" > /home/lab/.ssh/authorized_keys
if id lab >/dev/null 2>&1; then
    chown -R lab:lab /home/lab/.ssh
fi
chmod 600 /home/lab/.ssh/authorized_keys

printf '%s\n' "$keys" > /etc/dropbear/authorized_keys
chmod 600 /etc/dropbear/authorized_keys

printf '%s\n' "$keys" > /etc/russh/authorized_keys
chmod 600 /etc/russh/authorized_keys

echo "authorized_keys synced from $SHARED"
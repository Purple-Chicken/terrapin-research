#!/bin/sh
# Print the local and peer KEX algorithm lists from one SSH handshake.
# Auth is not completed. A working daemon still prints its KEXINIT.
set -eu
host=${1:?usage: show-peer-kex.sh HOST [PORT]}
port=${2:-22}
out=/tmp/peer-kex.out
ssh -vv -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new \
  -p "$port" "lab@${host}" exit >"$out" 2>&1 || true
awk '
  /local client KEXINIT proposal/ { which = "local" }
  /peer server KEXINIT proposal/ { which = "peer" }
  which && /KEX algorithms:/ {
    sub(/^.*KEX algorithms: /, "")
    print which ": " $0
    if (which == "peer") peer = $0
    which = ""
  }
  END {
    if (peer ~ /kex-strict-s-v00@openssh.com/) print "peer strict kex: offered"
    else print "peer strict kex: absent"
  }
' "$out"

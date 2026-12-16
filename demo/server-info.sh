#!/usr/bin/env bash
# Display lab topology and live container status.
# Run from repo root: ./demo/server-info.sh
# If docker socket is inaccessible, prints a clear message and still checks Gitea.

set -u

# --- container names (verify with: docker ps --format '{{.Names}}') ---
C_CLIENT=tp-client
C_ATTACK=tp-attack
C_SRV1=tp-server
C_SRV2=tp-server-patched        # change to tp-server-p if that is your compose name

DOCKER_OK=0
if docker info >/dev/null 2>&1; then
    DOCKER_OK=1
fi

cat <<EOF
================================================================
  TERRAPIN LAB — TOPOLOGY
================================================================
  $C_CLIENT     10.5.0.30   victim client (generates SSH key at start)
  $C_ATTACK     10.5.0.20   MITM relay host
  $C_SRV1       10.5.0.10   vulnerable snapshots
  $C_SRV2       10.5.0.11   patched snapshots
----------------------------------------------------------------
  Services on each server container:
    2222/tcp  OpenSSH       (vuln / patched strict-kex)
    2223/tcp  Dropbear
    2224/tcp  Gitea SSH
    2225/tcp  russh-server  (vuln / patched)
    3000/tcp  Gitea HTTP
      22/tcp  OpenSSH default
================================================================
EOF

echo
if [ "$DOCKER_OK" -eq 0 ]; then
    echo "!! Cannot talk to the Docker socket (permission denied)."
    echo "   Either run this script with sudo, temporarily add your user"
    echo "   to the docker group, or launch tmux as root."
    echo
    echo "== Gitea health (works without docker) =="
    for host in 10.5.0.10 10.5.0.11; do
        printf '  %-12s ' "$host"
        if curl -sf "http://${host}:3000/api/healthz" >/dev/null 2>&1; then
            echo "OK"
        else
            echo "DOWN"
        fi
    done
    exit 0
fi

echo "== docker ps =="
docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"

echo
echo "== Gitea health =="
for host in 10.5.0.10 10.5.0.11; do
    printf '  %-12s ' "$host"
    if curl -sf "http://${host}:3000/api/healthz" >/dev/null 2>&1; then
        echo "OK"
    else
        echo "DOWN"
    fi
done

echo
echo "== sshd listeners (container-side check) =="
for c in "$C_SRV1" "$C_SRV2"; do
    if docker ps --format '{{.Names}}' | grep -qx "$c"; then
        printf '  %-20s ' "$c"
        docker exec "$c" sh -c \
            'ss -ltn 2>/dev/null | awk "NR>1{print \$4}" | sort -u | tr "\n" " "'
        echo
    else
        echo "  $c: not running"
    fi
done

echo
echo "Tip: refresh manually with  watch -n 2 ./demo/server-info.sh"

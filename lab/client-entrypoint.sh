#!/bin/sh
set -eu

KEY_DIR=/etc/lab/ssh
KEY="$KEY_DIR/id_ed25519"
PUBKEY="$KEY.pub"

GITEA_PORT=3000
GITEA_USER=lab
SERVERS="10.5.0.10 10.5.0.11"
SHARED_PUBKEYS=/shared/pubkeys

mkdir -p "$KEY_DIR" "$SHARED_PUBKEYS"
chmod 700 "$KEY_DIR"

# Idempotent: reuse the key on container restart, regenerate on rebuild.
if [ ! -s "$KEY" ]; then
    ssh-keygen -t ed25519 -N "" -f "$KEY" -C "lab@tp-client"
fi

# Publish pubkey for server-side authorized_keys sync.
# Public key only; private key never leaves this container.
cp "$PUBKEY" "$SHARED_PUBKEYS/tp-client.pub"
chmod 644 "$SHARED_PUBKEYS/tp-client.pub"

PUBKEY_BODY=$(cat "$PUBKEY")

# Register with Gitea on both servers. The /api/v1/user call doubles as a
# readiness probe: it returns 200 only once Gitea is up AND the lab user
# has been created by gitea-seed.
for host in $SERVERS; do
    echo "[client] waiting for Gitea on ${host}:${GITEA_PORT}"
    i=0
    until curl -sf -u "${GITEA_USER}:${LAB_SSH_PASSWORD}" \
        "http://${host}:${GITEA_PORT}/api/v1/user" >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -ge 120 ]; then
            echo "[client] timed out waiting for ${host}" >&2
            exit 1
        fi
        sleep 1
    done
    echo "[client] Gitea ready on ${host}"

    body=$(printf '{"title":"tp-client","key":"%s"}' "$PUBKEY_BODY")
    code=$(curl -s -o /tmp/gitea-key.out -w '%{http_code}' \
        -u "${GITEA_USER}:${LAB_SSH_PASSWORD}" \
        -H 'Content-Type: application/json' \
        -d "$body" \
        "http://${host}:${GITEA_PORT}/api/v1/user/keys")

    case "$code" in
        201) echo "[client] registered key on ${host}" ;;
        422) echo "[client] key already registered on ${host}" ;;
        *)
            echo "[client] key registration failed on ${host}: HTTP ${code}" >&2
            cat /tmp/gitea-key.out >&2
            exit 1
            ;;
    esac
done

# SSH client config: use only our lab key, don't hang on first-connect prompts.
mkdir -p /root/.ssh
cat > /root/.ssh/config <<EOF
Host 10.5.0.10 10.5.0.11 10.5.0.20
    IdentityFile $KEY
    IdentitiesOnly yes
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
EOF
chmod 600 /root/.ssh/config

echo "[client] entrypoint complete"
exec "$@"

#!/bin/sh
# Rehearse the demo from the docker host. Exits 0 only when every check passes.
# Does not build images and does not start an interception session.
set -eu

cd "$(dirname "$0")/.."
fail=0

note() { printf '%s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }
ok() { printf 'ok: %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*"; }

if docker info >/dev/null 2>&1; then
  USE_SUDO=0
elif sudo docker info >/dev/null 2>&1; then
  USE_SUDO=1
else
  printf 'FAIL: docker is not usable from this account\n'
  exit 1
fi

docker_cmd() {
  if [ "$USE_SUDO" -eq 1 ]; then
    sudo docker "$@"
  else
    docker "$@"
  fi
}

need_running() {
  name=$1
  state=$(docker_cmd inspect -f '{{.State.Status}}' "$name" 2>/dev/null || true)
  if [ "$state" != "running" ]; then
    bad "$name is ${state:-missing}. Start the lab with: docker compose up -d"
  else
    ok "$name is running"
  fi
}

copy_script() {
  container=$1
  script=$2
  docker_cmd exec "$container" mkdir -p /opt/lab
  docker_cmd cp "demo/bin/$script" "$container:/opt/lab/$script"
  docker_cmd exec "$container" chmod 0755 "/opt/lab/$script"
}

expect() {
  label=$1
  needle=$2
  shift 2
  if output=$("$@" 2>&1); then
    :
  else
    bad "$label (command failed)"
    printf '%s\n' "$output" | tail -n 20
    return
  fi
  if printf '%s\n' "$output" | grep -F -q "$needle"; then
    ok "$label"
  else
    bad "$label (missing: $needle)"
    printf '%s\n' "$output" | tail -n 30
  fi
}

note "---- containers ----"
need_running tp-server
need_running tp-server-patched
need_running tp-client
need_running tp-attack
if [ "$fail" -ne 0 ]; then
  note "Fix the containers, then rerun demo/preflight.sh"
  exit 1
fi

if ! docker_cmd exec tp-attack command -v ping >/dev/null 2>&1; then
  bad "tp-attack has not finished its startup apt-get. Wait, then check: docker logs tp-attack"
  exit 1
fi
ok "tp-attack startup packages are installed"

note "---- copy presenter scripts into the running containers ----"
for script in show-release.sh show-strict-kex.sh show-listeners.sh ping-lab.sh; do
  copy_script tp-server "$script"
  copy_script tp-server-patched "$script"
done
for script in show-release.sh show-strict-kex.sh show-peer-kex.sh demo-russh.sh ping-lab.sh; do
  copy_script tp-client "$script"
done
copy_script tp-attack ping-lab.sh
ok "scripts are in /opt/lab"

note "---- pins ----"
expect "vulnerable release" "role=vulnerable" docker_cmd exec tp-server /opt/lab/show-release.sh
expect "patched release" "role=patched" docker_cmd exec tp-server-patched /opt/lab/show-release.sh
expect "client release" "role=vulnerable-client" docker_cmd exec tp-client /opt/lab/show-release.sh

note "---- strict key exchange in the binaries ----"
expect "vulnerable sshd has no strict kex" "sshd: strict kex ABSENT" docker_cmd exec tp-server /opt/lab/show-strict-kex.sh
expect "vulnerable dropbear has no strict kex" "dropbear: strict kex ABSENT" docker_cmd exec tp-server /opt/lab/show-strict-kex.sh
expect "vulnerable russh has no strict kex" "russh-server: strict kex ABSENT" docker_cmd exec tp-server /opt/lab/show-strict-kex.sh
expect "patched sshd has strict kex" "sshd: strict kex PRESENT" docker_cmd exec tp-server-patched /opt/lab/show-strict-kex.sh
expect "patched dropbear has strict kex" "dropbear: strict kex PRESENT" docker_cmd exec tp-server-patched /opt/lab/show-strict-kex.sh
expect "patched russh has strict kex" "russh-server: strict kex PRESENT" docker_cmd exec tp-server-patched /opt/lab/show-strict-kex.sh
expect "client ssh has no strict kex" "ssh: strict kex ABSENT" docker_cmd exec tp-client /opt/lab/show-strict-kex.sh

note "---- listeners and handshake advertisement ----"
check_ports() {
  role=$1
  container=$2
  output=$(docker_cmd exec "$container" /opt/lab/show-listeners.sh 2>&1 || true)
  for port in 22 2222 2223 2224 3000; do
    if printf '%s\n' "$output" | grep -E -q ":${port}([^0-9]|$)"; then
      ok "$role port $port"
    else
      bad "$role port $port"
      printf '%s\n' "$output"
    fi
  done
}
check_ports vulnerable tp-server
check_ports patched tp-server-patched
expect "vulnerable OpenSSH does not offer strict kex" "peer strict kex: absent" \
  docker_cmd exec tp-client /opt/lab/show-peer-kex.sh 10.5.0.10 22
expect "patched OpenSSH offers strict kex" "peer strict kex: offered" \
  docker_cmd exec tp-client /opt/lab/show-peer-kex.sh 10.5.0.11 22

note "---- sessions that the demo will run ----"
note "russh-client is not part of the live run-of-show"
if docker_cmd exec tp-client /opt/lab/demo-russh.sh 10.5.0.10 vulnerable-ok >/tmp/preflight-russh-vuln.out 2>&1 \
  && grep -F -q vulnerable-ok /tmp/preflight-russh-vuln.out; then
  ok "russh exec to vulnerable server"
else
  warn "russh exec to vulnerable server failed; continuing"
fi
if docker_cmd exec tp-client /opt/lab/demo-russh.sh 10.5.0.11 patched-ok >/tmp/preflight-russh-patch.out 2>&1 \
  && grep -F -q patched-ok /tmp/preflight-russh-patch.out; then
  ok "russh exec to patched server"
else
  warn "russh exec to patched server failed; continuing"
fi
expect "gitea on vulnerable server" "200" docker_cmd exec tp-client curl -s -o /dev/null -w '%{http_code}' http://10.5.0.10:3000/api/healthz
expect "gitea on patched server" "200" docker_cmd exec tp-client curl -s -o /dev/null -w '%{http_code}' http://10.5.0.11:3000/api/healthz
expect "client can ping the lab" "10.5.0.10" docker_cmd exec tp-client /opt/lab/ping-lab.sh

note "---- result ----"
if [ "$fail" -eq 0 ]; then
  note "READY. Open demo/DEMO.md for the live run-of-show."
  exit 0
fi
note "NOT READY. Fix the FAIL lines above before demo day."
exit 1

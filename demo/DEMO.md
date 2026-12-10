# Demo run-of-show

You are already SSH'd to the docker host. The clone and `docker compose up -d --build` are already done. `./demo/preflight.sh` has printed `READY`.

This run-of-show shows the lab and the strict key exchange difference. The password is already in the client environment, so you do not type it.

## Panes

From the docker host:

```bash
./demo/tmux-layout.sh
```

```text
tp-server                 tp-server-patched
10.5.0.10 vulnerable      10.5.0.11 patched

tp-client                 tp-attack
10.5.0.30                 10.5.0.20
```

The script splits the window before it starts any container. Each server pane then prints its release, strict key exchange result, and listeners. The client pane prints the peer key exchange for `10.5.0.10` and `10.5.0.11`. The attacker pane is only a shell.

The prompt hostname tells you which pane you are in. Move with `Ctrl-b` and an arrow key. If an old session is still open, replace it:

```bash
tmux kill-session -t terrapin
./demo/tmux-layout.sh
```

If the session already exists from rehearsal:

```bash
tmux attach -t terrapin
```

## 1. The two servers are the same stack, different pins

In `tp-server`:

```bash
/opt/lab/show-release.sh
```

In `tp-server-patched`:

```bash
/opt/lab/show-release.sh
```

Say: the left pane is the November 2023 pin. The right pane is the February 2024 pin. Same four SSH services. The upstream version numbers barely move. The Debian revision is the Terrapin fix.

## 2. The binaries

In `tp-server`, then in `tp-server-patched`:

```bash
/opt/lab/show-strict-kex.sh
```

Say: strict key exchange is the countermeasure. Its name is `kex-strict-s-v00@openssh.com`. It is absent on the vulnerable OpenSSH, Dropbear, and russh binaries, and present on the patched ones.

## 3. The listeners

In either server:

```bash
/opt/lab/show-listeners.sh
```

Say: OpenSSH is 22, Dropbear is 2222, russh is 2223, Gitea SSH is 2224, Gitea HTTP is 3000. The patched server uses the same ports.

## 4. What the peer actually advertises

In `tp-client`:

```bash
/opt/lab/show-peer-kex.sh 10.5.0.10 22
/opt/lab/show-peer-kex.sh 10.5.0.11 22
```

Say: this is the handshake, not a login. The first command should end with `peer strict kex: absent`. The second should end with `peer strict kex: offered`. Our client is the pre-fix Bullseye client, so its own list does not offer `kex-strict-c-v00@openssh.com`. Strict key exchange is negotiated only when both sides advertise it, so a session from this client to the patched server still completes without it. The patched server is the control.

## 5. A real login on both russh servers

In `tp-client`:

```bash
/opt/lab/demo-russh.sh 10.5.0.10 vulnerable-ok
/opt/lab/demo-russh.sh 10.5.0.11 patched-ok
```

Say: both custom servers accept the lab user and run a command. The behavior you can see here is the version difference, which the binaries already showed.

## 6. Gitea is up

In `tp-client`:

```bash
curl -s -o /dev/null -w 'vulnerable gitea %{http_code}\n' http://10.5.0.10:3000/api/healthz
curl -s -o /dev/null -w 'patched gitea %{http_code}\n' http://10.5.0.11:3000/api/healthz
```

Say: both lines should be `200`. The private repo is `lab/russh-project`. Cloning it over SSH needs a user key, and that key is not in this demo.

## 7. The lab network

In `tp-attack`:

```bash
/opt/lab/ping-lab.sh
```

Say: the attacker, the client, and both servers are on `10.5.0.0/24`. That is the network this study uses.

## If a pane is not where you left it

```bash
hostname
```

You want `tp-server`, `tp-server-patched`, `tp-client`, or `tp-attack`. If a pane has dropped back to the docker host, enter the container again:

```bash
sudo -v
docker exec -it tp-server /bin/sh
docker exec -it tp-server-patched /bin/sh
docker exec -it tp-client /bin/bash
docker exec -it tp-attack /bin/bash
```

Use `sudo docker exec` if this account needs sudo for Docker. Run `sudo -v` first so the panes do not stop for a password.

If `/opt/lab/show-release.sh` is missing, you are in a container started before the scripts were copied. From the host, not from inside a pane, run `./demo/preflight.sh` again.

# Rehearsal

Run this on the machine that hosts Docker, after the lab is up. It is the same machine you SSH into for the demo. The check uses the commands in `demo/DEMO.md` and fails if any of them would fail on stage.

The clone and image build can already be done:

```bash
git clone https://github.com/Purple-Chicken/terrapin-research.git
cd terrapin-research
docker compose up -d --build
```

Build one service at a time if `snapshot.debian.org` returns 503. Then:

```bash
docker logs tp-attack
./demo/preflight.sh
```

Wait until the attacker log finishes `apt-get` before the preflight. A good run ends with `READY`. Leave the containers up.

`./demo/preflight.sh` also copies `/opt/lab` into the running containers. The notes under `notes/` stay on the host. `attack/`, `detect/`, and `scripts/` stay on the host too. They are not inside `tp-client` or either server. The presenter commands below do not need them.

What the check is confirming:

- All four containers are running, including both servers staying up after Gitea setup.
- `/etc/lab-release` is the vulnerable pin on `tp-server`, the patched pin on `tp-server-patched`, and the Bullseye client pin on `tp-client`.
- `kex-strict-s-v00@openssh.com` is absent from the vulnerable OpenSSH, Dropbear, and russh binaries, and present in the patched ones. The client binary does not contain it.
- Ports 22, 2222, 2223, 2224, and 3000 are listening.
- A handshake to port 22 shows the vulnerable server not offering strict key exchange, and the patched server offering it.
- `russh-client` prints `vulnerable-ok` and `patched-ok`.
- Both Gitea health URLs return success.

There is no SSH user key in the images. OpenSSH and Dropbear password login works, but it is interactive, so it is not part of the timed run-of-show. Gitea `git clone` waits on a public key and is not part of the demo.

If a line says `FAIL`, fix that item and rerun `./demo/preflight.sh`. Do not go into the room on a failed rehearsal.

Then practice the live order once:

```bash
./demo/tmux-layout.sh
```

Follow `demo/DEMO.md` from "On stage". Detach with `Ctrl-b d` when you are done. The containers keep running.

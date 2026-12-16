CLIENT TEST NOTES — tp-client
================================================================
Run these inside the CLIENT shell pane (window 1, top-left).
Every command is safe to run repeatedly; none keep state.

1. CONNECTIVITY
----------------------------------------------------------------
  ping -c 2 10.5.0.10        # vulnerable server
  ping -c 2 10.5.0.11        # patched server
  ping -c 2 10.5.0.20        # attacker relay host

2. DIRECT SSH — NO ATTACK (should succeed)
----------------------------------------------------------------
  ssh -p 2222 lab@10.5.0.10 "hostname; uname -sr; date"   # OpenSSH vuln
  ssh -p 2223 lab@10.5.0.10 "hostname; uname -sr; date"   # Dropbear
  ssh -p 2225 lab@10.5.0.11 "hostname; uname -sr; date"   # russh patched

  Compare against patched/vuln on the other ports:
  ssh -p 2222 lab@10.5.0.11 "hostname; uname -sr; date"
  ssh -p 2225 lab@10.5.0.10 "hostname; uname -sr; date"

3. GITEA CLONE — NO ATTACK
----------------------------------------------------------------
  rm -rf /tmp/russh-clone
  git clone ssh://git@10.5.0.10:2224/lab/russh-project.git /tmp/russh-clone
  ls -la /tmp/russh-clone
  head -40 /tmp/russh-clone/README.md

4. THROUGH THE ATTACKER (start relay in ATTACKER pane first)
----------------------------------------------------------------
  ssh -p 2222 lab@10.5.0.20 "hostname; uname -sr; date"
  ssh -p 2223 lab@10.5.0.20 "hostname; uname -sr; date"
  ssh -p 2225 lab@10.5.0.20 "hostname; uname -sr; date"

  Verbose handshake:
  ssh -vvv -p 2222 lab@10.5.0.20 "hostname" 2>&1 \
    | grep -iE 'kex|strict|seq|terrapin|prefix'

5. SERVER-SIDE LOGS (use the server panes in window 1)
----------------------------------------------------------------
  VULN pane:     tail -f /var/log/auth.log
  PATCHED pane:  tail -f /var/log/auth.log
  Gitea:         tail -f /var/log/gitea/gitea.log   (if present)

6. CLEANUP
----------------------------------------------------------------
  rm -rf /tmp/russh-clone

#!/bin/sh
# Report whether the strict key exchange algorithm name is in each binary.
check() {
  name=$1
  path=$2
  if [ ! -f "$path" ]; then
    echo "$name: not installed"
    return
  fi
  if grep -a -q 'kex-strict-s-v00@openssh.com' "$path"; then
    echo "$name: strict kex PRESENT"
  else
    echo "$name: strict kex ABSENT"
  fi
}

check sshd /usr/sbin/sshd
check dropbear /usr/sbin/dropbear
check russh-server /usr/local/bin/russh-server
check ssh /usr/bin/ssh

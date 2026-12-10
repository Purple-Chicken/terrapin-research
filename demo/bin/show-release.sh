#!/bin/sh
# Print the pin baked into this container.
echo "---- $(hostname) ----"
if [ -f /etc/lab-release ]; then
  cat /etc/lab-release
else
  echo "no /etc/lab-release (this container is not a pinned lab image)"
fi
if command -v ssh >/dev/null 2>&1; then
  ssh -V 2>&1
fi
if command -v dpkg >/dev/null 2>&1; then
  dpkg -l openssh-server openssh-client dropbear-bin 2>/dev/null | awk 'NR==1 || /^ii/'
fi

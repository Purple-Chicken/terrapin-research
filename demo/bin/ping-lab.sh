#!/bin/sh
# Confirm the four lab addresses answer.
set -eu
for ip in 10.5.0.10 10.5.0.11 10.5.0.20 10.5.0.30; do
  ping -c 1 -W 2 "$ip"
done

#!/bin/sh
# Run one command on russh-server. The password is already in the image environment.
set -eu
host=${1:?usage: demo-russh.sh HOST [label]}
label=${2:-ok}
russh-client --target "${host}:2223" --user lab --password "$LAB_SSH_PASSWORD" -- echo "$label"

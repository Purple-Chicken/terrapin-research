#!/usr/bin/env bash
# Demo Day tmux layout — 2 windows.
#   Window 0 "info":   CLIENT NOTES (left) | SERVER INFO (right)
#   Window 1 "shells": CLIENT | ATTACKER
#                      VULN   | PATCHED
#
# Run from repo root: ./demo/tmux-layout.sh
# Switch windows with Ctrl-b 0 / Ctrl-b 1 (or Ctrl-b n / p).
#
# If docker isn't accessible to your user, this script falls back to
# 'sudo docker' (you'll be prompted once per shell pane), or run the
# script itself with sudo for a root-owned tmux session with no prompts.

set -eu

SESSION="terrapin-demo"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NOTES="$ROOT/demo/client-notes.md"
INFO="$ROOT/demo/server-info.sh"

# --- container names (verify with: docker ps --format '{{.Names}}') ---
C_CLIENT="tp-client"
C_ATTACK="tp-attack"
C_SRV1="tp-server"
C_SRV2="tp-server-patched"        # change to tp-server-p if needed

if docker info >/dev/null 2>&1; then
    DOCKER="docker"
    INFO_CMD="watch -n 2 $INFO"
else
    DOCKER="sudo docker"
    INFO_CMD="sudo watch -n 2 $INFO"
    echo "Warning: docker socket not accessible without sudo."
    echo "Panes will use 'sudo docker ...' and may prompt for your password once."
fi

tmux kill-session -t "$SESSION" 2>/dev/null || true
tmux new-session -d -s "$SESSION" -x 220 -y 60 -n info

# ---------- Window 0: info ----------
P_NOTES=$(tmux display-message -p -t "$SESSION:info" '#{pane_id}')
P_INFO=$(tmux split-window -h -t "$P_NOTES" -P -F '#{pane_id}')

tmux select-pane -t "$P_NOTES" -T "CLIENT NOTES  (press q to quit less)"
tmux select-pane -t "$P_INFO"  -T "SERVER INFO  (watch)"

tmux send-keys -t "$P_NOTES" "less +G $NOTES" C-m
tmux send-keys -t "$P_INFO"  "$INFO_CMD" C-m

# ---------- Window 1: shells ----------
tmux new-window -t "$SESSION" -n shells
P_CLIENT=$(tmux display-message -p -t "$SESSION:shells" '#{pane_id}')
P_ATTACK=$(tmux split-window -h -t "$P_CLIENT" -P -F '#{pane_id}')
P_SRV1=$(tmux split-window -v -t "$P_CLIENT" -P -F '#{pane_id}')
P_SRV2=$(tmux split-window -v -t "$P_ATTACK" -P -F '#{pane_id}')
tmux select-layout -t "$SESSION:shells" tiled

tmux select-pane -t "$P_CLIENT" -T "CLIENT  ($C_CLIENT)"
tmux select-pane -t "$P_ATTACK" -T "ATTACKER  ($C_ATTACK)"
tmux select-pane -t "$P_SRV1"   -T "VULN SERVER  ($C_SRV1)"
tmux select-pane -t "$P_SRV2"   -T "PATCHED SERVER  ($C_SRV2)"

tmux send-keys -t "$P_CLIENT" "$DOCKER exec -it $C_CLIENT bash" C-m
tmux send-keys -t "$P_ATTACK" "$DOCKER exec -it $C_ATTACK bash" C-m
tmux send-keys -t "$P_SRV1"   "$DOCKER exec -it $C_SRV1 bash" C-m
tmux send-keys -t "$P_SRV2"   "$DOCKER exec -it $C_SRV2 bash" C-m

# ---------- styling ----------
for w in "$SESSION:info" "$SESSION:shells"; do
    tmux set-option -w -t "$w" pane-border-status top
    tmux set-option -w -t "$w" pane-border-format " #{pane_title} "
    tmux set-option -w -t "$w" pane-border-style "fg=colour244"
    tmux set-option -w -t "$w" pane-active-border-style "fg=colour33"
done

tmux set-option -t "$SESSION" status-style "bg=colour235,fg=colour250"
tmux set-option -t "$SESSION" window-status-current-style "bg=colour33,fg=colour230,bold"

tmux select-window -t "$SESSION:info"
tmux select-pane -t "$P_NOTES"
tmux attach -t "$SESSION"

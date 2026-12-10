#!/bin/sh
# Split the window into four panes first, then start each container.
# Top left: vulnerable server. Top right: patched server.
# Bottom left: client. Bottom right: attacker.
set -eu

session=${1:-terrapin}
if docker info >/dev/null 2>&1; then
  docker_bin=docker
else
  docker_bin="sudo docker"
fi
if tmux has-session -t "$session" 2>/dev/null; then
  echo "session '$session' already exists. Attach with: tmux attach -t $session"
  echo "Replace it with: tmux kill-session -t $session && ./demo/tmux-layout.sh"
  exit 1
fi

tmux new-session -d -s "$session" -n lab
top_left=$(tmux display-message -p -t "$session:0.0" '#{pane_id}')
top_right=$(tmux split-window -h -t "$top_left" -P -F '#{pane_id}')
bottom_left=$(tmux split-window -v -t "$top_left" -P -F '#{pane_id}')
bottom_right=$(tmux split-window -v -t "$top_right" -P -F '#{pane_id}')

server_shows='/opt/lab/show-release.sh; /opt/lab/show-strict-kex.sh; /opt/lab/show-listeners.sh; exec /bin/sh'
client_shows='/opt/lab/show-peer-kex.sh 10.5.0.10 22; /opt/lab/show-peer-kex.sh 10.5.0.11 22; exec bash'

tmux send-keys -t "$top_left" "$docker_bin exec -it tp-server /bin/sh -c '$server_shows'" C-m
tmux send-keys -t "$top_right" "$docker_bin exec -it tp-server-patched /bin/sh -c '$server_shows'" C-m
tmux send-keys -t "$bottom_left" "$docker_bin exec -it tp-client /bin/bash -c '$client_shows'" C-m
tmux send-keys -t "$bottom_right" "$docker_bin exec -it tp-attack /bin/bash" C-m
tmux select-pane -t "$bottom_left"
tmux attach -t "$session"

#!/bin/sh
# Build the four-pane view from the docker host.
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
  exit 1
fi

tmux new-session -d -s "$session" -n lab
tmux send-keys -t "$session:0.0" "$docker_bin exec -it tp-server /bin/sh" C-m
tmux split-window -h -t "$session:0.0"
tmux send-keys -t "$session:0.1" "$docker_bin exec -it tp-server-patched /bin/sh" C-m
tmux split-window -v -t "$session:0.0"
tmux send-keys -t "$session:0.2" "$docker_bin exec -it tp-client /bin/bash" C-m
tmux split-window -v -t "$session:0.1"
tmux send-keys -t "$session:0.3" "$docker_bin exec -it tp-attack /bin/bash" C-m
tmux select-layout -t "$session:0" tiled
tmux select-pane -t "$session:0.2"
tmux attach -t "$session"

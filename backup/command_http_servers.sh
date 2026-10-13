#!/bin/bash
set -e

PIDS=()
cleanup() {
    for PID in "${PIDS[@]}"; do
        kill "$PID" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

uv run codes/origin.py &
PIDS+=("$!")

uv run codes/proxy.py &
PIDS+=("$!")

wait -n "${PIDS[@]}"

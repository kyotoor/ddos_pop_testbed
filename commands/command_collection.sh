#!/bin/bash
source commands/config.sh

PIDS=()

for i in "${!PRIVATE_IP_LIST[@]}"; do
    IP="${PRIVATE_IP_LIST[i]}"
    uv run codes/flows_collection.py \
        --ip "$IP" \
        --schedule "$WINDOW_SCHEDULE" \
        --start-time "$START_TIME" &
    PIDS+=("$!")
done

STATUS=0
for PID in "${PIDS[@]}"; do
    wait "$PID" || STATUS=1
done

exit "$STATUS"

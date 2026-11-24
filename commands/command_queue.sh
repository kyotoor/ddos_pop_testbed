#!/bin/bash
source commands/config.sh

# START_TIME="${START_TIME:-$(date +%s)}"

uv run codes/flows_queue_counter.py \
    --dir "$FLOWS_DIR" \
    --output "$QUEUE_COUNT_CSV" \
    --interval "$RECORD_INTERVAL" \
    --start-time "$START_TIME" \
    --ips "${PRIVATE_IP_LIST[@]}"

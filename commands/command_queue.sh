#!/bin/bash
source commands/config.sh

DIR="output/flows"
OUTPUT="results/queue/queue_count.csv"

exec uv run codes/flows_queue_counter.py \
    --dir "$DIR" \
    --output "$OUTPUT" \
    --interval "$RECORD_INTERVAL" \
    --ips "${PRIVATE_IP_LIST[@]}"

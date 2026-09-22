#!/bin/bash

TIME=$(date +"%Y%m%d_%H%M%S")

RECORD_INTERVAL=0.1

WINDOW_SIZE_01=0.5

uv run psrecord \
    "uv run codes/flows_mitigation.py --ip 192.168.100.101 --window_size ${WINDOW_SIZE_01}" \
    --log "output/cpu_usage/ip_192.168.100.101/${TIME}.csv" \
    --plot "output/cpu_usage/ip_192.168.100.101/${TIME}.png" \
    --interval "${RECORD_INTERVAL}" \
    --include-children &

wait
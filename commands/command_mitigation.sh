#!/bin/bash
source commands/config.sh

START_TIME="${START_TIME:-$(date +%s)}"
PIDS=()

for i in "${!PRIVATE_IP_LIST[@]}"; do
    IP="${PRIVATE_IP_LIST[i]}"
    uv run psrecord \
        "uv run codes/flows_mitigation.py --ip '$IP' --schedule '$WINDOW_SCHEDULE' --start-time '$START_TIME' --method '$METHOD'" \
        --log "results/cpu_usage/ip_${IP}/${TIME}.csv" \
        --plot "results/cpu_usage/ip_${IP}/${TIME}.png" \
        --interval "${RECORD_INTERVAL}" \
        --include-children &
    PIDS+=("$!")
done

STATUS=0
for PID in "${PIDS[@]}"; do
    wait "$PID" || STATUS=1
done
exit "$STATUS"

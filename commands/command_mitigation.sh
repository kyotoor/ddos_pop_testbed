#!/bin/bash
source commands/config.sh

for i in "${!PRIVATE_IP_LIST[@]}"; do
    IP="${PRIVATE_IP_LIST[i]}"
    WINDOW_SIZE="${WINDOW_SIZE_LIST[i]}"

    uv run psrecord \
        "uv run codes/flows_mitigation.py --ip "$IP" --window_size ${WINDOW_SIZE}" \
        --log "results/cpu_usage/ip_${IP}/${TIME}.csv" \
        --plot "results/cpu_usage/ip_${IP}/${TIME}.png" \
        --interval "${RECORD_INTERVAL}" \
        --include-children &
        
done

wait
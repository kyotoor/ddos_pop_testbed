#!/bin/bash
set -o pipefail
source commands/config.sh || exit 1

mitigation_pids=()

for i in "${!PRIVATE_IP_LIST[@]}"; do
    IP="${PRIVATE_IP_LIST[i]}"
    WINDOW_SIZE="${WINDOW_SIZE_LIST[i]}"

    PYTHONUNBUFFERED=1 uv run psrecord \
        "uv run codes/flows_mitigation.py --ip ${IP} --window_size ${WINDOW_SIZE}" \
        --log "output/cpu_usage/ip_${IP}/${TIME}.csv" \
        --plot "output/cpu_usage/ip_${IP}/${TIME}.png" \
        --interval "${RECORD_INTERVAL}" \
        --include-children 2>&1 |
        while IFS= read -r line || [[ -n "$line" ]]; do
            printf '[%s] %s\n' "$IP" "$line"
        done &

    mitigation_pids+=("$!")
done

mitigation_status=0
for mitigation_pid in "${mitigation_pids[@]}"; do
    wait "$mitigation_pid" || mitigation_status=1
done
exit "$mitigation_status"

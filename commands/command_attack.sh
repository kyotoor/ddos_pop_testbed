#!/bin/bash
source commands/config.sh

PIDS=()
for IP in "${PRIVATE_IP_LIST[@]}"; do
    echo "Starting attack from $IP"
    (
        ssh -i ~/.ssh/id_rsa ryosuke@$IP \
            "cd /tmp && sudo python3 - --source-ip '$IP' --start-time '$START_TIME'" \
            < codes/attack.py > "$ATTACK_LOG_DIR/ip_${IP}.log" 2>&1
    ) &
    PIDS+=("$!")
done

STATUS=0
for PID in "${PIDS[@]}"; do
    wait "$PID" || STATUS=1
done
exit "$STATUS"

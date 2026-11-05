#!/bin/bash
source commands/config.sh

START_TIME="${START_TIME:-$(date +%s)}"
ATTACK_MODE="${ATTACK_MODE:-flow}"

case "$ATTACK_MODE" in
    flow|syn) ;;
    *) echo "Invalid ATTACK_MODE: $ATTACK_MODE (choose flow or syn)" >&2; exit 2 ;;
esac

ATTACK_LOG_DIR="results/attack/${TIME}"
mkdir -p "$ATTACK_LOG_DIR"
echo "Attack logs: $ATTACK_LOG_DIR"
echo "Attack mode: $ATTACK_MODE"

PIDS=()
for IP in "${PRIVATE_IP_LIST[@]}"; do
    echo "Starting attack from $IP"
    (
        set -o pipefail
        ssh -i ~/.ssh/id_rsa ryosuke@$IP \
            "cd /tmp && sudo python3 - --source-ip '$IP' --start-time '$START_TIME' --attack-mode '$ATTACK_MODE'" \
            < codes/attack.py 2>&1 | tee "$ATTACK_LOG_DIR/ip_${IP}.log"
    ) &
    PIDS+=("$!")
done

STATUS=0
for PID in "${PIDS[@]}"; do
    wait "$PID" || STATUS=1
done
exit "$STATUS"

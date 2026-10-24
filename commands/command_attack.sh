#!/bin/bash
source commands/config.sh
START_TIME="${START_TIME:-$(date +%s)}"
ATTACK_MODE="${ATTACK_MODE:-flow}"
case "$ATTACK_MODE" in
    flow|syn) ;;
    *) echo "Invalid ATTACK_MODE: $ATTACK_MODE (choose flow or syn)" >&2; exit 2 ;;
esac

for IP in "${PRIVATE_IP_LIST[@]}"; do
    echo "Starting attack from $IP"
    ssh -i ~/.ssh/id_rsa ryosuke@$IP \
        "cd /tmp && sudo python3 - --source-ip '$IP' --start-time '$START_TIME' --attack-mode '$ATTACK_MODE'" \
        < codes/attack.py &
done

wait

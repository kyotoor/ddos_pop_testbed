#!/bin/bash
source commands/config.sh
START_TIME="${START_TIME:-$(date +%s)}"

for IP in "${PRIVATE_IP_LIST[@]}"; do
    echo "Starting attack from $IP"
    ssh -i ~/.ssh/id_rsa ryosuke@$IP \
        "cd /tmp && sudo python3 - --source-ip '$IP' --start-time '$START_TIME'" \
        < codes/attack.py &
done

wait

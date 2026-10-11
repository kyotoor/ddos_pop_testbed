#!/bin/bash
source commands/config.sh

for IP in "${PRIVATE_IP_LIST[@]}"; do
    echo "Starting attack from $IP"
    ssh -i ~/.ssh/id_rsa ryosuke@$IP \
        "cd /tmp && sudo python3 - --source-ip '$IP'" \
        < codes/attack.py &
done

wait

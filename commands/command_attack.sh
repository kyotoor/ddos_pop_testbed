#!/bin/bash
source commands/config.sh

for IP in "${PRIVATE_IP_LIST[@]}"; do
    echo "Starting attack from $IP"
    ssh -i ~/.ssh/naist/id_rsa ryosuke@$IP\
        'sudo python3 -' < /home/ryosuke/Desktop/ddos_pop_testbed/codes/attack.py &
done

wait
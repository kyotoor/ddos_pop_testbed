#!/bin/bash

PRIVATE_IP_LIST=(
    "192.168.100.101"
    # "192.168.100.102"
    # "192.168.100.103"
    # "192.168.100.104"
    # "192.168.100.105"
    # "192.168.100.106"
    # "192.168.100.107"
    # "192.168.100.108"
)

for IP in "${PRIVATE_IP_LIST[@]}"; do
    echo "Stopping attack on $IP"
    ssh -i ~/.ssh/naist/id_rsa ryosuke@$IP \
        "sudo pkill -f '^python3 -$'" &
done

wait

echo "All attacks stopped."
#!/bin/bash
set -e

source commands/config.sh

for IP in "${PRIVATE_IP_LIST[@]}"; do
    scp -i ~/.ssh/id_rsa \
        "output/attack_scheduler/ip_${IP}_attack_scheduler.pkl" \
        "codes/config.py" \
        "ryosuke@${IP}:/tmp/"
done

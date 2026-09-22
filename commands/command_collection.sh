#!/bin/bash
source commands/config.sh

for i in "${!PRIVATE_IP_LIST[@]}"; do
    IP="${PRIVATE_IP_LIST[i]}"
    WINDOW_SIZE="${WINDOW_SIZE_LIST[i]}"
    
    uv run codes/flows_collection.py --ip "$IP"\
        --window_size ${WINDOW_SIZE} &
done

wait
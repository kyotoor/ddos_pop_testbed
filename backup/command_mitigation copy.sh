#!/bin/bash

TIME=$(date +"%Y%m%d_%H%M%S")
RECORD_INTERVAL=1

WINDOW_SIZE_01=0.5
WINDOW_SIZE_02=0.5
WINDOW_SIZE_03=0.5
WINDOW_SIZE_04=0.5
WINDOW_SIZE_05=0.5
WINDOW_SIZE_06=0.5
WINDOW_SIZE_07=0.5
WINDOW_SIZE_08=0.5

echo "WINDOW_SIZE_01=[${WINDOW_SIZE_01}]"
echo "WINDOW_SIZE_02=[${WINDOW_SIZE_02}]"
echo "WINDOW_SIZE_03=[${WINDOW_SIZE_03}]"
echo "WINDOW_SIZE_04=[${WINDOW_SIZE_04}]"
echo "WINDOW_SIZE_05=[${WINDOW_SIZE_05}]"
echo "WINDOW_SIZE_06=[${WINDOW_SIZE_06}]"
echo "WINDOW_SIZE_07=[${WINDOW_SIZE_07}]"
echo "WINDOW_SIZE_08=[${WINDOW_SIZE_08}]"

uv run psrecord 'uv run codes/flows_mitigation.py --ip "192.168.100.101" --window_size ${WINDOW_SIZE_01}' \
    --log output/cpu_usage/ip_192.168.100.101/${TIME}.csv \
    --plot output/cpu_usage/ip_192.168.100.101/${TIME}.png \
    --interval ${RECORD_INTERVAL} \
    --include-children &

wait
#!/bin/bash

# uv run codes/flows_mitigation.py --ip "192.168.100.101" --window_size 0.5 &
# uv run codes/flows_mitigation.py --ip "192.168.100.102" --window_size 0.1 &
# uv run codes/flows_mitigation.py --ip "192.168.100.103" --window_size 0.1 &
# uv run codes/flows_mitigation.py --ip "192.168.100.104" --window_size 0.1 &
# uv run codes/flows_mitigation.py --ip "192.168.100.105" --window_size 0.1 &
# uv run codes/flows_mitigation.py --ip "192.168.100.106" --window_size 0.1 &
# uv run codes/flows_mitigation.py --ip "192.168.100.107" --window_size 0.1 &
# uv run codes/flows_mitigation.py --ip "192.168.100.108" --window_size 0.1 &

uv run psrecord 'uv run codes/flows_mitigation.py --ip "192.168.100.101" --window_size 0.5' \
    --log output/cpu_usage/resource.csv \
    --plot output/cpu_usage/resource.png \
    --interval 0.1 \
    --include-children

wait
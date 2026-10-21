#!/bin/bash

# WINDOW_SIZE_LIST=(
#     "0.1"
#     "0.2"
#     "0.5"
#     "1.0"
#     "2.0"
#     "4.0"
#     "5.0"
#     "6.0"
#     "8.0"
#     "10.0"
# )

PRIVATE_IP_LIST=(
    "192.168.100.101"
    "192.168.100.102"
    "192.168.100.103"
    "192.168.100.104"
    "192.168.100.105"
    "192.168.100.106"
    "192.168.100.107"
    "192.168.100.108"
    "192.168.100.109"
    "192.168.100.110"
)

TIME=$(date +"%Y%m%d_%H%M%S")
RECORD_INTERVAL=1.0



#WINDOW_SCHEDULE="${WINDOW_SCHEDULE:-output/priority_scheduler/window_schedule.pkl}"
WINDOW_SCHEDULE="output/priority_scheduler/window_schedule_${PRIORITY}.pkl"
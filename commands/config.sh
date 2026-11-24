#!/bin/bash

export PRIVATE_IP_LIST=(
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

export TIME=$(date +"%Y%m%d_%H%M%S")
export RECORD_INTERVAL=1.0
export EVALUATION_ROOT="evaluation"
export FLOWS_DIR="output/flows"
export QUEUE_COUNT_CSV="results/queue/queue_count.csv"
export ATTACK_LOG_DIR="results/attack/${TIME}"
mkdir -p "$ATTACK_LOG_DIR"

export METHODS=(
    "combined"
    # "mca"
    # "divergence"
)

export PRIORITIES=(
    "small"
    "medium"
    # "large"
    # "xgb"
    # "lstm"
    # "xgb_simple"
    # "ideal"
    # "order"
)
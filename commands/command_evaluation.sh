#!/bin/bash

source commands/config.sh

EVALUATION_ROOT="${EVALUATION_ROOT:-evaluation}"

METHODS=(
    "combined"
    # "mca"
    # "divergence"
)

PRIORITIES=(
    "small"
    "medium"
    "large"
    "xgb"
    "lstm"
    "xgb_simple"
    # "ideal"
    # "order"
)

for priority in "${PRIORITIES[@]}"; do
    for method in "${METHODS[@]}"; do
        export PRIORITY="$priority"
        export METHOD="$method"

        echo "PRIORITY=$PRIORITY METHOD=$METHOD"

        uv run psrecord "/bin/bash commands/command_main.sh" \
            --include-children \
            --interval 1 \
            --log results/cpu_usage/total_activity.txt \
            --plot results/cpu_usage/total_activity.png

        uv run codes/visualization.py

        mkdir -p "${EVALUATION_ROOT}/${priority}/${method}"
        cp -r results/ figures/ "${EVALUATION_ROOT}/${priority}/${method}/"
    done
done

#!/bin/bash

source commands/config.sh

METHODS=(
    "combined"
    # "mca"
    # "divergence"
)

PRIORITIES=(
    # "small"
    # "medium"
    # "large"
    # "lstm"
    # "xgb_simple"
    # "xgb"
    # "ideal"
    "order"
)

for priority in "${PRIORITIES[@]}"; do
    for method in "${METHODS[@]}"; do
        export PRIORITY="$priority"
        export METHOD="$method"

        echo "PRIORITY=$PRIORITY METHOD=$METHOD"
        #command -v uv

        uv run psrecord "/bin/bash commands/command_main.sh" \
            --include-children \
            --interval 1 \
            --log results/cpu_usage/total_activity.txt \
            --plot results/cpu_usage/total_activity.png

        uv run codes/visualization.py

        mkdir -p "evaluation/${priority}/${method}"
        cp -r results/ figures/ "evaluation/${priority}/${method}/"
        #/bin/bash commands/command_init.sh
    done
done

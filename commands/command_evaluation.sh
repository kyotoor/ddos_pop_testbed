#!/bin/bash
source commands/config.sh
/bin/bash commands/command_init.sh
uv run codes/config.py

for priority in "${PRIORITIES[@]}"; do
    for method in "${METHODS[@]}"; do
        export PRIORITY="$priority"
        export METHOD="$method"
        export WINDOW_SCHEDULE="output/priority_scheduler/window_schedule_${PRIORITY}.pkl"

        echo "PRIORITY = $PRIORITY, METHOD = $METHOD"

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

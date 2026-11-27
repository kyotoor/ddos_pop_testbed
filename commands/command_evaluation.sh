#!/bin/bash
source commands/config.sh
/bin/bash commands/command_init.sh
uv run codes/config.py
export METHOD="combined"

for priority in "${PRIORITIES[@]}"; do
    export PRIORITY="$priority"
    export WINDOW_SCHEDULE="output/priority_scheduler/window_schedule_${PRIORITY}.pkl"

    echo "PRIORITY = $PRIORITY"

    uv run psrecord "/bin/bash commands/command_main.sh" \
        --include-children \
        --interval 1 \
        --log results/cpu_usage/total_activity.txt \
        --plot results/cpu_usage/total_activity.png

    uv run codes/visualization.py

    mkdir -p "${EVALUATION_ROOT}/${priority}/combined"
    cp -r results/ figures/ "${EVALUATION_ROOT}/${priority}/combined/"
done

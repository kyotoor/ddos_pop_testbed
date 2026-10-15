#!/bin/bash

source commands/config.sh

uv run psrecord "/bin/bash commands/command_main.sh" \
    --include-children \
    --interval 1 \
    --log results/cpu_usage/total_activity.txt \
    --plot results/cpu_usage/total_activity.png
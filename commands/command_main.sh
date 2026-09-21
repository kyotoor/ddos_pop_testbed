#!/bin/bash

/bin/bash commands/command_attack.sh &
/bin/bash commands/command_collection.sh &
/bin/bash commands/command_mitigation.sh &
# uv run codes/packets_counter.py
# uv run codes/flows_priority.py

wait
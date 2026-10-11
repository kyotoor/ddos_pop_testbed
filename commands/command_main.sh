#!/bin/bash
/bin/bash commands/command_schedule.sh

/bin/bash commands/command_attack.sh &
PID_ATTACK=$!

/bin/bash commands/command_collection.sh &
PID_COLLECTION=$!

/bin/bash commands/command_mitigation.sh &
PID_MITIGATION=$!

/bin/bash commands/command_queue.sh &
PID_QUEUE=$!

uv run codes/packets_counter.py &
PID_COUNTER=$!

# Wait for all processes to finish (except queue)
wait "$PID_ATTACK" "$PID_COLLECTION" "$PID_MITIGATION" "$PID_COUNTER"

# Stop queue process
kill "$PID_QUEUE" 2>/dev/null
wait "$PID_QUEUE" 2>/dev/null

echo "All processes finished."
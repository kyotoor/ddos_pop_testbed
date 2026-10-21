#!/bin/bash
set -e

echo "Priority: $PRIORITY"



source commands/config.sh
# if [[ ! -f "$WINDOW_SCHEDULE" ]]; then
#     echo "Missing window schedule: $WINDOW_SCHEDULE. Run uv run codes/scheduler_creation.py first." >&2
#     exit 1
# fi
/bin/bash commands/command_schedule.sh

export START_TIME="$(python3 -c 'import time; print(time.time() + 5)')"

PIDS=()
cleanup() {
    for PID in "${PIDS[@]}"; do
        kill -- "-$PID" 2>/dev/null || true
    done
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

setsid /bin/bash commands/command_collection.sh &
PID_COLLECTION=$!
PIDS+=("$PID_COLLECTION")

setsid /bin/bash commands/command_mitigation.sh &
PID_MITIGATION=$!
PIDS+=("$PID_MITIGATION")

setsid /bin/bash commands/command_queue.sh &
PID_QUEUE=$!
PIDS+=("$PID_QUEUE")

setsid uv run codes/packets_counter.py --start-time "$START_TIME" &
PID_COUNTER=$!
PIDS+=("$PID_COUNTER")

setsid /bin/bash commands/command_attack.sh &
PID_ATTACK=$!
PIDS+=("$PID_ATTACK")

# Wait for all processes to finish (except queue)
ACTIVE=("$PID_ATTACK" "$PID_COLLECTION" "$PID_MITIGATION" "$PID_COUNTER")
while (( ${#ACTIVE[@]} )); do
    wait -n -p FINISHED "${ACTIVE[@]}"
    REMAINING=()
    for PID in "${ACTIVE[@]}"; do
        [[ "$PID" == "$FINISHED" ]] || REMAINING+=("$PID")
    done
    ACTIVE=("${REMAINING[@]}")
done

# Stop queue process
kill -- "-$PID_QUEUE" 2>/dev/null || true
wait "$PID_QUEUE" 2>/dev/null || true
PIDS=()

echo "All processes finished."

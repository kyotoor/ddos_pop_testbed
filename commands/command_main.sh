#!/bin/bash
source commands/config.sh
/bin/bash commands/command_schedule.sh

export START_TIME="$(python3 -c 'import time; print(time.time() + 3)')"

PIDS=()
cleanup() {
    for PID in "${PIDS[@]}"; do
        kill -- "-$PID" 2>/dev/null || true
    done
}

trap cleanup EXIT

# Synchronize the start time
setsid /bin/bash commands/command_collection.sh &
PID_COLLECTION=$!
PIDS+=("$PID_COLLECTION")

# Synchronize the start time
setsid /bin/bash commands/command_mitigation.sh &
PID_MITIGATION=$!
PIDS+=("$PID_MITIGATION")

# Synchronize the start time
setsid /bin/bash commands/command_queue.sh &
PID_QUEUE=$!
PIDS+=("$PID_QUEUE")

# Count packets immediately until the experiment finishes.
setsid uv run codes/packets_counter.py &
PID_COUNTER=$!
PIDS+=("$PID_COUNTER")

# Synchronize the start time
setsid /bin/bash commands/command_attack.sh &
PID_ATTACK=$!
PIDS+=("$PID_ATTACK")

# Wait for attack, collection, and mitigation to finish.
ACTIVE=("$PID_ATTACK" "$PID_COLLECTION" "$PID_MITIGATION")

while (( ${#ACTIVE[@]} )); do
    wait -n -p FINISHED "${ACTIVE[@]}"
    REMAINING=()
    for PID in "${ACTIVE[@]}"; do
        [[ "$PID" == "$FINISHED" ]] || REMAINING+=("$PID")
    done
    ACTIVE=("${REMAINING[@]}")
done

# Stop measurements and wait for the packet counts to be saved.
kill -- "-$PID_QUEUE" "-$PID_COUNTER" 2>/dev/null || true
wait "$PID_QUEUE" 2>/dev/null || true
wait "$PID_COUNTER" || exit $?
PIDS=()

echo "All processes finished for ${PRIORITY} with ${METHOD}."

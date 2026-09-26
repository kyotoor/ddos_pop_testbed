source commands/config.sh

DIR="output/flows"
OUTPUT="results/queue/queue_count.csv"
DURATION=50

while [ $DURATION -gt 0 ]; do
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')

    for ip_dir in "$DIR"/ip_*; do
        for window_dir in "$ip_dir"/window_*; do

            ip=$(basename "$ip_dir")
            window=$(basename "$window_dir")

            count=$(find "$window_dir" -maxdepth 1 -type f | wc -l)

            echo "$timestamp,$ip,$window,$count" >> "$OUTPUT"
        done
    done

    sleep "$RECORD_INTERVAL"
done
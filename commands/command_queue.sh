source commands/config.sh

DIR="output/flows"
OUTPUT="results/queue/queue_count.csv"
DURATION=50

mkdir -p "$(dirname "$OUTPUT")"

IPS=(101 102 103 104 105 106 107 108)

echo "timestamp,101,102,103,104,105,106,107,108" > "$OUTPUT"

while true; do
    timestamp=$(date '+%Y-%m-%d %H:%M:%S.%3N')
    row="$timestamp"

    for ip in "${IPS[@]}"; do
        ip_dir="$DIR/ip_192.168.100.$ip"

        count=$(find "$ip_dir" -mindepth 2 -maxdepth 2 -type f 2>/dev/null | wc -l)

        row="$row,$count"
    done

    echo "$row" >> "$OUTPUT"

    sleep "$RECORD_INTERVAL"

done
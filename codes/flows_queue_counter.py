"""Periodically count flows in the saved batches that remain on disk."""

import argparse
import csv
from datetime import datetime
import math
from pathlib import Path
import pickle
import time


def count_flows(directory, ip):
    total = 0
    for path in (directory / f"ip_{ip}").glob("window_*/*.pkl"):
        try:
            with path.open("rb") as file:
                flows = pickle.load(file)
        except FileNotFoundError:
            # Mitigation may finish and remove a batch during the scan.
            continue
        if not isinstance(flows, dict):
            raise ValueError(f"Expected a flow dictionary in {path}")
        total += len(flows)
    return total


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=Path("output/flows"))
    parser.add_argument("--output", type=Path, default=Path("results/queue/queue_count.csv"))
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--start-time", type=float)
    parser.add_argument("--ips", nargs="+", required=True)
    args = parser.parse_args()
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("--interval must be a finite positive number")
    if args.start_time is not None and not math.isfinite(args.start_time):
        parser.error("--start-time must be finite")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["timestamp", *[ip.rsplit(".", 1)[-1] for ip in args.ips]])
        file.flush()
        try:
            if args.start_time is not None:
                time.sleep(max(0.0, args.start_time - time.time()))
            while True:
                timestamp = datetime.now().isoformat(sep=" ", timespec="milliseconds")
                counts = [count_flows(args.dir, ip) for ip in args.ips]
                writer.writerow([timestamp, *counts])
                file.flush()
                time.sleep(args.interval)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

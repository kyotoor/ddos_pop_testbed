import time
import pandas as pd
import config
import flows_detection
import argparse
import pickle
import csv
from concurrent.futures import ProcessPoolExecutor
from itertools import repeat
from pathlib import Path
from window_schedule import load_windows
import numpy as np

cov = None
mean = None
std = None
tam = None
sigma = None
bytes_reference_profile = None
flags_reference_profile = None
loaded_window_size = None

def init_worker(window_size):
    global cov, mean, std, tam, sigma
    global bytes_reference_profile, flags_reference_profile
    global loaded_window_size

    (
        cov,
        mean,
        std,
        tam,
        sigma,
        bytes_reference_profile,
        flags_reference_profile
    ) = flows_detection.load_model(window_size)
    loaded_window_size = window_size


def process_file(file_path, method):
    file_path = Path(file_path)
    window_size = float(file_path.parent.name.removeprefix("window_"))
    if loaded_window_size != window_size:
        init_worker(window_size)

    cols_stat = ["tcp_flags", "bytes", "pkts", "flow_duration"]
    cols_info = ["bytes_distributed", "flags_distributed"]

    bin_edges_bytes = config.BYTES_BIN_EDGES
    bin_edges_flags = config.FLAGS_BIN_EDGES

    with open(file_path, "rb") as f:
        current_flows = pickle.load(f)

    n_packets = sum(flow["pkts"] for flow in current_flows.values())
    threshold = np.load(config.DETECTION_MODEL_DIR + f"md_threshold_{window_size}.npy")

    # Measure detection CPU cost in the worker, excluding model/file I/O and waits.
    cpu_start = time.process_time()

    current_flows_stat = [
        [flow[col_stat] for col_stat in cols_stat]
        for flow in current_flows.values()
    ]

    current_flows_info = [
        [flow[col_info] for col_info in cols_info]
        for flow in current_flows.values()
    ]

    pred_stat = flows_detection.detection_flows_tam(
        cov,
        mean,
        std,
        tam,
        sigma,
        pd.DataFrame(current_flows_stat)
    )

    pred_info = flows_detection.detection_flows_info(
        pd.DataFrame(current_flows_info),
        bin_edges_bytes,
        bin_edges_flags,
        bytes_reference_profile,
        flags_reference_profile
    )

    pred = flows_detection.detection_model(
        pred_stat,
        pred_info,
        #sigma,
        #mean,
        threshold,
        method,
        window_size
        #config.THRESHOLD_ALPHA
    )

    cpu_seconds = time.process_time() - cpu_start
    file_path.unlink()

    #print(pred)

    return pred, cpu_seconds, n_packets

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required = True)
    parser.add_argument("--window_size", type = float)
    parser.add_argument("--schedule", type = Path)
    parser.add_argument("--start-time", type = float)
    parser.add_argument(
        "--method",
        choices = ["combined", "mca", "divergence"],
        required = True,
    )

    args = parser.parse_args()

    start_time = args.start_time if args.start_time is not None else time.time()
    scheduled = args.window_size is None
    method = args.method


    if scheduled:
        windows = load_windows(args.schedule, args.ip)
        duration = (len(windows) - 1) * config.INTERVAL
        print(f"IP: {args.ip}, Schedule: {args.schedule}, Flow Mitigating...")
    else:
        duration = config.INTERVAL_SECOND
        print(f"IP: {args.ip}, Window Size: {args.window_size}, Flow Mitigating...")
    end_time = start_time + duration
    path = Path(config.FLOWS_DIR) / f"ip_{args.ip}"
    done_path = path / ".collection_done"

    with ProcessPoolExecutor(max_workers = 20) as pool:
        output_path = config.PREDICTION_DIR + f"ip_{args.ip}.txt"
        timing_path = Path(config.PREDICTION_DIR) / f"timing_ip_{args.ip}.txt"
        batch_timing_path = Path(config.PREDICTION_DIR) / f"timing_batches_ip_{args.ip}.csv"
        batch_timing_tmp_path = batch_timing_path.with_suffix(".csv.tmp")
        # Do not leave timings from a previous run if this run fails.
        timing_path.unlink(missing_ok=True)
        batch_timing_path.unlink(missing_ok=True)
        batch_timing_tmp_path.unlink(missing_ok=True)
        pred_num = 0
        pred_normal = 0
        total_cpu_seconds = 0.0
        total_packets = 0
        batch_timings = []

        while True:
            # Check the marker first: once present, the collector cannot add files.
            collection_done = not scheduled
            if scheduled:
                try:
                    collection_done = done_path.stat().st_mtime >= start_time
                except FileNotFoundError:
                    collection_done = False

            files = sorted(path.glob("window_*/*.pkl"))
            if files:
                result = list(pool.map(process_file, files, repeat(method)))
                #print(result)
                #print(type(result), len(result), sum(result))
                predictions, cpu_seconds, packet_counts = zip(*result)
                flat_array = np.concatenate(predictions)
                total_cpu_seconds += sum(cpu_seconds)
                total_packets += sum(packet_counts)
                batch_timings.extend(zip(cpu_seconds, packet_counts))

                pred_num = pred_num + int(flat_array.size)
                pred_normal = pred_normal + int(flat_array.sum()) 
                #print(result)
            elif time.time() >= end_time and collection_done:
                with open(output_path, 'w', encoding='utf-8') as f:
                    f.write(f"{pred_num} {pred_normal}")
                timing_path.write_text(
                    f"{total_cpu_seconds} {total_packets}\n", encoding="utf-8"
                )
                with batch_timing_tmp_path.open("w", encoding="utf-8", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow(("cpu_seconds", "packet_count"))
                    writer.writerows(batch_timings)
                batch_timing_tmp_path.replace(batch_timing_path)
                break
            else:
                time.sleep(0.01)


if __name__ == "__main__":
    main()

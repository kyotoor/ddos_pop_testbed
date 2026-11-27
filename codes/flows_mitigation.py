import time
import pandas as pd
import config
import flows_detection
import argparse
import pickle
from concurrent.futures import ProcessPoolExecutor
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


def process_file(file_path):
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

    threshold = np.load(config.DETECTION_MODEL_DIR + f"md_threshold_{window_size}.npy")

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

    predictions = flows_detection.detection_model(
        pred_stat,
        pred_info,
        threshold,
        "all",
        window_size
    )
    total = predictions["combined"].size
    detected = {
        method: int(np.count_nonzero(pred))
        for method, pred in predictions.items()
    }

    file_path.unlink()

    return total, detected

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
        duration = len(windows) * config.INTERVAL
        print(f"IP: {args.ip}, Schedule: {args.schedule}, Flow Mitigating...")
    else:
        duration = config.INTERVAL_SECOND
        print(f"IP: {args.ip}, Window Size: {args.window_size}, Flow Mitigating...")
    end_time = start_time + duration
    path = Path(config.FLOWS_DIR) / f"ip_{args.ip}"
    done_path = path / ".collection_done"

    with ProcessPoolExecutor(max_workers = 20) as pool:
        output_path = config.PREDICTION_DIR + f"ip_{args.ip}.txt"
        pred_num = 0
        detected_counts = {method: 0 for method in config.DETECTION_METHODS}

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
                for total, detected in pool.map(process_file, files):
                    pred_num += total
                    for detection_method, count in detected.items():
                        detected_counts[detection_method] += count
            elif time.time() >= end_time and collection_done:
                # Keep the selected method's existing output format.
                with open(output_path, 'w', encoding='utf-8') as f:
                    f.write(f"{pred_num} {detected_counts[method]}")
                for detection_method, count in detected_counts.items():
                    directory = Path(config.PREDICTION_DIR) / detection_method
                    directory.mkdir(parents = True, exist_ok = True)
                    (directory / f"ip_{args.ip}.txt").write_text(
                        f"{pred_num} {count}", encoding = "utf-8"
                    )
                break
            else:
                time.sleep(0.01)


if __name__ == "__main__":
    main()

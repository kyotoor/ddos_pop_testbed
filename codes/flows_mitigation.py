import time
from scapy.all import *
import packets_to_flows as packets
import pandas as pd
import os
import config
import flows_detection
import psutil
import numpy as np
import argparse
import pickle
from concurrent.futures import ProcessPoolExecutor
import csv

cov = None
mean = None
std = None
tam = None
sigma = None
bytes_reference_profile = None
flags_reference_profile = None


def init_worker(window_size):
    global cov, mean, std, tam, sigma
    global bytes_reference_profile, flags_reference_profile

    (
        cov,
        mean,
        std,
        tam,
        sigma,
        bytes_reference_profile,
        flags_reference_profile
    ) = flows_detection.load_model(window_size)


def process_file(file_path):

    cols_stat = ["tcp_flags", "bytes", "pkts", "flow_duration"]
    cols_info = ["bytes_distributed", "flags_distributed"]

    bin_edges_bytes = config.BYTES_BIN_EDGES
    bin_edges_flags = config.FLAGS_BIN_EDGES

    with open(file_path, "rb") as f:
        current_flows = pickle.load(f)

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
        sigma,
        config.THRESHOLD_ALPHA
    )

    # with open(config.PREDICTION_DIR + f"ip_{ip}_pred.csv", "w", newline="") as f:
    #     writer = csv.writer(f)

    # writer.writerow(pred)
    os.remove(file_path)

    return pred

def main():

    start_time = time.time()

    with ProcessPoolExecutor(
        max_workers = 20,
        initializer = init_worker,
        initargs = (window_size,)
    ) as pool:

        while time.time() - start_time < interval_time or any(os.scandir(path)):

            files = [
                os.path.join(path, file)
                for file in os.listdir(path)
                if not file.endswith(".tmp")
            ]

            if not files:
                time.sleep(0.01)
                continue

            list(pool.map(process_file, files))

if __name__ == "__main__":

    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required = True)
    parser.add_argument(
        "--window_size",
        required = True,
        type = float
    )

    args = parser.parse_args()

    window_size = args.window_size
    ip = args.ip

    print(
        f"IP: {ip}, Window Size: {window_size}, Flow Mitigating..."
    )

    path = config.FLOWS_DIR + f"ip_{ip}/window_{window_size}/"

    interval_time = config.INTERVAL_SECOND

    #os.makedirs(config.PREDICTION_DIR + f"ip_{ip}_pred.csv", exist_ok = True)

    main()
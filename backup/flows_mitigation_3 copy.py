import time
import socket
from scapy.all import *
import packets_to_flows as packets
import pandas as pd
import os
import config
import flows_detection
import threading
import psutil
import numpy as np
import argparse
import threading
import pickle
from concurrent.futures import ProcessPoolExecutor


def main():
    proc = psutil.Process(os.getpid())
    start_time = time.time()
    flows_dict = {}
    lock = threading.Lock()
    ready = threading.Event()
    pred_list = []

    cov, mean, std, tam, sigma, bytes_reference_profile, flags_reference_profile = flows_detection.load_model(window_size)

    cols_stat = ["tcp_flags", "bytes", "pkts", "flow_duration"]
    cols_info = ["bytes_distributed", "flags_distributed"]

    bin_edges_bytes = config.BYTES_BIN_EDGES
    bin_edges_flags = config.FLAGS_BIN_EDGES

    while time.time() - start_time < interval_time or any(os.scandir(path)):

        is_empty = not any(os.scandir(path))

        if is_empty:
            time.sleep(0.01)
            continue
        
        for file in os.listdir(path):

            file_path = os.path.join(path, file)

            if file.endswith(".tmp"): continue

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

            #print(pred)
            os.remove(file_path)

if __name__ == "__main__":
    global window_size
    global ip
    global network_interface
    global path

    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required = True)
    parser.add_argument("--window_size", required = True, type = float, default = 6)
    args = parser.parse_args()
    
    window_size = args.window_size
    ip = args.ip
    print(f"IP: {ip}, Window Size: {window_size}, Flow Mitigating...")

    path = "output/flows/window_" + str(window_size) + "/ip_" + str(ip) + "/"
    interval_time = config.INTERVAL_SECOND
    network_interface = config.NETWORK_INTERFACE

    main()
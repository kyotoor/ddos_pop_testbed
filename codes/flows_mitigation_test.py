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

def main():
    proc = psutil.Process(os.getpid())
    start_time = time.time()
    flows_dict = {}
    lock = threading.Lock()
    pred_list = []

    cov, mean, std, tam, sigma, bytes_reference_profile, flags_reference_profile = flows_detection.load_model(window_size)

    def packet_handler(packet):
        with lock:
            packets.process_packets(flows_dict, packet)

    sniffer = AsyncSniffer(
        iface = network_interface,
        filter = "tcp or udp",
        prn = packet_handler,
        store = False
        )

    start_time_burden = time.perf_counter()
    start_mem = proc.memory_info().rss / (1024 * 1024)
    proc.cpu_percent(interval = None)

    cols_stat = ["tcp_flags", "bytes", "pkts", "flow_duration"]
    cols_info = ["bytes_distributed", "flags_distributed"]

    bin_edges_bytes = config.BYTES_BIN_EDGES
    bin_edges_flags = config.FLAGS_BIN_EDGES
    
    sniffer.start()

    while True:
        time.sleep(window_size)  # Adjust the sleep time as needed
        
        current_flows_stat = [
            [flow[col_stat] for col_stat in cols_stat]
            for flow in flows_dict.values()
        ]

        current_flows_info = [
            [flow[col_info] for col_info in cols_info]
            for flow in flows_dict.values()
        ]

        #current_flows = list(flows_dict.values())
       
        if current_flows_stat:
            # Statistical analysis of the current flows
            pred_stat = flows_detection.detection_flows_tam(
                cov, 
                mean, 
                std, 
                tam, 
                sigma, 
                pd.DataFrame(current_flows_stat)
            )

            # Information-theoeretic analysis of the current flows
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
            
            print(pred)
            pred_list.extend(pred)
        
        flows_dict.clear()

        if time.time() - start_time > stop_time:
            break

    sniffer.stop()

    end_time_burden = time.perf_counter()
    end_mem = proc.memory_info().rss / (1024 * 1024)
    cpu_usage = proc.cpu_percent(interval = None)
    
    # Calculate the detection score
    pred_array = np.array(pred_list, dtype = np.int8)
    true_array = np.zeros_like(pred_array, dtype = np.int8)
    flows_detection.accuracy(pred_array, true_array)

    # Calculate the CPU usage and the memory usage
    elapsed_time = end_time_burden - start_time_burden
    mem_difference = end_mem - start_mem

    print("\n--- CPU and Memory Usage ---")
    print(f"Time: {elapsed_time:.4f} seconds")
    print(f"Memory Change: {mem_difference:+.4f} MB (End: {end_mem:.4f} MB)")
    print(f"Average CPU Usage: {cpu_usage:.4f}%")


if __name__ == "__main__":
    global window_size
    global ip
    global stop_time
    global network_interface

    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required = True)
    parser.add_argument("--window_size", required = True, type = float, default = 6)
    args = parser.parse_args()
    
    window_size = args.window_size
    ip = args.ip
    print(f"IP: {ip}, Window Size: {window_size}")

    stop_time = config.STOP_TIME
    network_interface = config.NETWORK_INTERFACE

    main()
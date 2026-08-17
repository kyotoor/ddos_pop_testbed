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

def main():
    proc = psutil.Process(os.getpid())
    start_time = time.time()
    flows_dict = {}
    hostname = socket.gethostname()
    my_ip = socket.gethostbyname(hostname)
    lock = threading.Lock()
    pred_list = []

    cov, mean, std, tam, sigma = flows_detection.load_model(config.NETFLOW_WINDOW)

    def packet_handler(packet):
        with lock:
            packets.process_packets(my_ip, flows_dict, packet)

    sniffer = AsyncSniffer(
        iface = network_interface,
        filter = "tcp or udp",
        prn = packet_handler,
        store = False
        )

    start_time_burden = time.perf_counter()
    start_mem = proc.memory_info().rss / (1024 * 1024)
    proc.cpu_percent(interval = None)
    
    sniffer.start()

    while True:
        time.sleep(netflow_window)
        
        for flow_key in flows_dict:
            del flows_dict[flow_key]["start_time"]

        current_flows = list(flows_dict.values())
       
        if current_flows:
            pred = flows_detection.detection_flows\
            (cov, mean, std, tam, sigma, pd.DataFrame(current_flows))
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
    netflow_window = config.NETFLOW_WINDOW
    stop_time = config.STOP_TIME
    network_interface = config.NETWORK_INTERFACE
    main()
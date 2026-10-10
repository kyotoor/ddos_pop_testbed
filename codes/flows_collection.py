import time
import socket
from scapy.all import *
import packets_to_flows as packets
import pandas as pd
import os
import config
import threading
import psutil
import numpy as np
import argparse
import csv
import threading
import pickle
import queue
from datetime import datetime

def main():
    proc = psutil.Process(os.getpid())
    start_time = time.time()
    flows_dict = {}
    lock = threading.Lock()
    ready = threading.Event()
    q = queue.Queue()
    amount_flows_list = []
 
    def packet_handler(packet):
        with lock:
            packets.process_packets(flows_dict, packet)

    def save_worker():
        while True:
            current_flows = q.get()

            if current_flows is None:
                q.task_done()
                break
            
            #file_path = "output/flows/window_" + str(window_size) + "/ip_" + str(ip) + "/data_" + str(time.monotonic()) + ".pkl"
            file_path = config.FLOWS_DIR + f"ip_{ip}/window_{window_size}/data_{time.monotonic()}.pkl"
            tmp_file_path = file_path + ".tmp"

            with open(tmp_file_path, "wb") as f:
                pickle.dump(current_flows, f, protocol = pickle.HIGHEST_PROTOCOL)

            os.replace(tmp_file_path, file_path)
            q.task_done()

    sniffer = AsyncSniffer(
        iface = network_interface,
        filter= f"src host {ip} and (tcp or udp)",
        prn = packet_handler,
        store = False,
        started_callback = ready.set,
    )

    worker = threading.Thread(target = save_worker)
    worker.start()
    sniffer.start()
    #flows_dict = {}
    start_time = time.monotonic()
    end_time = start_time + stop_time
    next_run = start_time + window_size

    while True:
        wake_time = min(next_run, end_time)
        time.sleep(max(0.0, wake_time - time.monotonic()))

        finished = time.monotonic() >= end_time

        if finished:
            sniffer.stop()

        with lock:
            current_flows = flows_dict
            flows_dict = {}

        if current_flows:
            q.put(current_flows)

            # print("size of flows_dict:", len(current_flows))
            amount_flows_list.append({
                "time": datetime.now(),
                "counts": len(current_flows)
            })

        if finished:
            break

        next_run += window_size
    
    q.join()
    q.put(None)
    worker.join()

    save_path = config.AMOUNT_FLOWS_DIR + f"ip_{ip}/time_{time.time()}_amount_flows"
    #save_path_csv = config.AMOUNT_FLOWS_DIR + f"ip_{ip}/time_{time.time()}_amount_flows"

    with open(save_path + ".pkl", "wb") as file:
        pickle.dump(amount_flows_list, file, protocol = pickle.HIGHEST_PROTOCOL)

    # with open(save_path + ".csv", "w", newline="", encoding="utf-8") as file:
    #     writer = csv.DictWriter(file, fieldnames=["time", "counts"])
    #     writer.writeheader()
    #     writer.writerows(amount_flows_list)

if __name__ == "__main__":
    global window_size
    global ip
    global stop_time
    global network_interface

    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required = True)
    parser.add_argument("--window_size", required = True, type = float, default = 1)
    args = parser.parse_args()
    
    window_size = args.window_size
    ip = args.ip
    print(f"IP: {ip}, Window Size: {window_size}, Flow Collecting...")

    stop_time = config.STOP_TIME
    network_interface = config.NETWORK_INTERFACE

    main()

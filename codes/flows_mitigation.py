import time
import socket
from scapy.all import *
import packets_to_flows as packets
import pandas as pd
import os
import config
import detection_flows
import threading
import numpy as np

def main():
    start_time = time.time()
    flows_dict = {}
    hostname = socket.gethostname()
    my_ip = socket.gethostbyname(hostname)
    lock = threading.Lock()
    pred_list = []

    cov, mean, std, tam, sigma = detection_flows.load_model(config.NETFLOW_WINDOW)

    def packet_handler(packet):
        with lock:
            packets.process_packets(my_ip, flows_dict, packet)

    sniffer = AsyncSniffer(
        iface = network_interface,
        filter = "tcp or udp",
        prn = packet_handler,
        store = False
        )

    sniffer.start()

    while True:
        time.sleep(netflow_window)
        
        for flow_key in flows_dict:
            del flows_dict[flow_key]["start_time"]

        current_flows = list(flows_dict.values())
       
        if current_flows:
            pred = detection_flows.detection_flows\
            (cov, mean, std, tam, sigma, pd.DataFrame(current_flows))
            pred_list.extend(pred)
        
        flows_dict.clear()

        if time.time() - start_time > stop_time:
            break

    sniffer.stop()
    
    # Calculate the detection score
    pred_array = np.array(pred_list, dtype = np.int8)
    true_array = np.zeros_like(pred_array, dtype = np.int8)
    detection_flows.accuracy(pred_array, true_array)

    # Calculate the CPU usage
    
    # Calculate the memory usage


if __name__ == "__main__":
    netflow_window = config.NETFLOW_WINDOW
    stop_time = config.STOP_TIME
    network_interface = config.NETWORK_INTERFACE
    main()
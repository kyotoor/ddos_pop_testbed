import time
import socket
from scapy.all import *
import packets_to_flows as packets
import pandas as pd
import os
import config

def main() -> list:
    flows_list = []
    start_time = time.time()
    flows_dict = {}
    hostname = socket.gethostname()
    my_ip = socket.gethostbyname(hostname)

    def packet_handler(packet):
        packets.process_packets(my_ip, flows_dict, packet)

    sniffer = AsyncSniffer(
        iface = network_interface,
        filter = "tcp or udp",
        prn = packet_handler,
        store = False
        )

    while True:
        sniffer.start()
        time.sleep(netflow_window)
        sniffer.stop()
        
        for flow_key in flows_dict:
            del flows_dict[flow_key]["start_time"]
            #del flows_dict[flow_key]
        
        flows_list.append(list(flows_dict.values()))
        flows_dict.clear()

        if time.time() - start_time > stop_time:
            break

    return flows_list

def dict_to_list(data_dict) -> list:
    records = []
    for data_record in data_dict:
        for flow in data_record:
            record = [
                flow["tcp_flags"],
                flow["in_bytes"],
                flow["out_bytes"],
                flow["in_pkts"],
                flow["out_pkts"],
                flow["flow_duration"]
            ]
            records.append(record)
    return records

if __name__ == "__main__":
    netflow_window = config.NETFLOW_WINDOW
    stop_time = config.STOP_TIME
    network_interface = config.NETWORK_INTERFACE
    data_dict = main()
    
    data_list = dict_to_list(data_dict)
    df = pd.DataFrame(
        data_list,
        columns = [
            "tcp_flags",
            "in_bytes",
            "out_bytes",
            "in_pkts",
            "out_pkts",
            "flow_duration"
            ]
    )

    df.to_csv(config.CSV_FILE_SNIFF_OUTPUT, index = False)
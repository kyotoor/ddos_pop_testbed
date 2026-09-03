import time
import socket
from scapy.all import *
import packets_to_flows as packets
import pandas as pd
import os
from scapy.all import PcapReader
import config

def main() -> list:
    flows_list = []
    start_time = time.time()
    flows_dict = {}

    hostname = socket.gethostname()
    my_ip = socket.gethostbyname(hostname)

    window_start = None

    with PcapReader(pcap_file) as pcap_reader:
        for packet in pcap_reader:

            if not (packet.haslayer(TCP) or packet.haslayer(UDP)):
                continue

            packet_time = float(packet.time)
            # print(packet_time)

            if window_start is None:
                window_start = packet_time

            # Important Processing Function
            # print(flows_dict)
            packets.process_packets(my_ip, flows_dict, packet)
            # print(flows_dict)

            if packet_time - window_start >= netflow_window:

                for flow_key in flows_dict:
                    del flows_dict[flow_key]["start_time"]

                flows_list.append(list(flows_dict.values()))
                flows_dict.clear()

                window_start = packet_time

            # これは将来的には，消す．最後には消す．
            if time.time() - start_time > stop_time:
                print("Breakしてるってよ")
                print(time.time() - start_time)
                break

    return flows_list


def dict_to_list(data_dict) -> list:
    records = []
    for data_record in data_dict:
        for flow in data_record:
            record = [
                flow["tcp_flags"],
                flow["bytes"],
                flow["pkts"],
                flow["flow_duration"]
            ]
            records.append(record)
    return records


if __name__ == "__main__":
    netflow_window_list = config.NETFLOW_WINDOW_LIST
    pcap_file = config.PCAP_FILE_OUTPUT
    # 最後には消す
    stop_time = config.STOP_TIME

    for i in netflow_window_list:
        netflow_window = i
        data_dict = main()
        data_list = dict_to_list(data_dict)

        df = pd.DataFrame(
            data_list,
            columns = [
                "tcp_flags",
                "bytes",
                "pkts",
                "flow_duration"
            ]
        )

        df.to_csv(config.CSV_DIR + f"benign_only_flow_pcap_{netflow_window}.csv", index = False)
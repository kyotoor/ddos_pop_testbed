import time
from scapy.all import *
import packets_to_flows as packets
import pandas as pd
from scapy.all import PcapReader
import config
import gc

def main(pcap_file, netflow_window) -> list:
    flows_list = []
    start_time = time.time()
    window_start = None

    with PcapReader(pcap_file) as pcap_reader:
        
        flows_dict = {}

        for packet in pcap_reader:

            if not (packet.haslayer(TCP) or packet.haslayer(UDP)):
                continue

            packet_time = float(packet.time)

            if window_start is None:
                window_start = packet_time
            
            if packet_time - window_start < netflow_window:
                packets.process_packets(
                    flows_dict,
                    packet
                )
            else:
                for flow_key in flows_dict:
                    flows_dict[flow_key].pop("start_time", None)
                flows_list.append(list(flows_dict.values()))
                flows_dict.clear()
                window_start = packet_time

    return flows_list


def dict_to_list(data_dict) -> list:
    records = []

    for data_record in data_dict:
        for flow in data_record:
            record = [
                flow["tcp_flags"],
                flow["bytes"],
                flow["pkts"],
                flow["flow_duration"],
                flow["bytes_distributed"],
                flow["flags_distributed"]
            ]
            records.append(record)

    return records

if __name__ == "__main__":
    netflow_window_list = config.NETFLOW_WINDOW_LIST
    pcap_file = config.PCAP_FILE_OUTPUT

    for i in netflow_window_list:
        print("Create the csv file for window size " + str(i))
        netflow_window = i

        data_dict = main(pcap_file, netflow_window)
        data_list = dict_to_list(data_dict)

        df = pd.DataFrame(
            data_list,
            columns = [
                "tcp_flags",
                "bytes",
                "pkts",
                "flow_duration",
                "bytes_distributed",
                "flags_distributed"
            ]
        )

        df.to_csv(
            config.CSV_DIR
            + f"benign_only_flow_pcap_{netflow_window}.csv",
            index = False
        )
        print("CSV file created for window size: ", netflow_window)

        del data_dict
        del data_list
        del df
        gc.collect()
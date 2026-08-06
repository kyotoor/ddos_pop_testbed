import pandas as pd
import numpy as np
from scapy.all import PcapReader, PcapWriter, IP, TCP, UDP
from collections import defaultdict

# Load files
data_dir = 'data/original/'

csv_file_suspicious = data_dir + '20241119_anomalous_suspicious.csv'
df_suspicious = pd.read_csv(csv_file_suspicious, skipinitialspace=True)
df_suspicious_drop = df_suspicious.drop(columns=["anomalyID", "taxonomy", "heuristic", "distance", "nbDetectors", "label"])

csv_file_notice = data_dir + '20241119_notice.csv'
df_notice = pd.read_csv(csv_file_notice, skipinitialspace=True)

rule_sets = defaultdict(set)

for rule in df_suspicious_drop.itertuples(index=False, name=None):
    mask = tuple(i for i, x in enumerate(rule) if pd.notna(x))
    rule_sets[mask].add(tuple(rule[i] for i in mask))

print(rule_sets)

# Define input and output pcap file paths in advance
input_pcap = data_dir + '202411191400.pcap'
output_pcap = 'output/benign_only.pcap'

print("Start filtering benign packets...")

# Start filtering benign packets
with PcapReader(input_pcap) as pcap_in, \
    PcapWriter(output_pcap, append = False, linktype = 1) as pcap_out:

    for pkt_count, pkt in enumerate(pcap_in, 1):
        
        if IP in pkt:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            
            if TCP in pkt:
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
            elif UDP in pkt:
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
            else:
                continue  # Skip packets that are neither TCP nor UDP

            packet_tuple = (src_ip, src_port, dst_ip, dst_port)

            matched_bad_flow = any(
                tuple(packet_tuple[i] for i in mask) in rules
                for mask, rules in rule_sets.items()
            )


        if matched_bad_flow:
            #print(f"Matched: {packet_tuple}")
            continue

        pcap_out.write(pkt)
        #print(pkt)
        
        # Progress reporting every 100,000 packets
        if pkt_count % 100000 == 0:
            print(f"{pkt_count} Finished...")
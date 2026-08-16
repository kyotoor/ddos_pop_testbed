import pandas as pd
import numpy as np
import config
from scapy.all import PcapReader, PcapWriter, IP, TCP, UDP
from collections import defaultdict

# Load file
data_dir = config.DATA_DIR

# Suspicious CSV file
csv_file_suspicious = config.CSV_FILE_SUSPICIOUS
df_suspicious = pd.read_csv(csv_file_suspicious, skipinitialspace = True)
df_suspicious_drop = df_suspicious.drop(columns=["anomalyID", "taxonomy", "heuristic", "distance", "nbDetectors", "label"])

# Notice CSV file
csv_file_notice = config.CSV_FILE_NOTICE
df_notice = pd.read_csv(csv_file_notice, skipinitialspace = True)
df_notice_drop = df_notice.drop(columns=["anomalyID", "taxonomy", "heuristic", "distance", "nbDetectors", "label"])

# Rule sets for suspicious and notice packets
rule_sets = defaultdict(set)
notice_rule_sets = defaultdict(set)

for rule in df_suspicious_drop.itertuples(index = False, name = None):
    mask = tuple(i for i, x in enumerate(rule) if pd.notna(x))
    rule_sets[mask].add(tuple(rule[i] for i in mask))

for rule in df_notice_drop.itertuples(index = False, name = None):
    mask = tuple(i for i, x in enumerate(rule) if pd.notna(x))
    notice_rule_sets[mask].add(tuple(rule[i] for i in mask))

# Packet filtering function
# Define input and output pcap file paths in advance
input_pcap = config.PCAP_FILE_INPUT
output_pcap = config.PCAP_FILE_OUTPUT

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

            matched_notice_flow = any(
                tuple(packet_tuple[i] for i in mask) in rules
                for mask, rules in notice_rule_sets.items()
            )

        if matched_bad_flow == True and matched_notice_flow == False:
            #print(f"Matched: {packet_tuple}")
            continue

        pcap_out.write(pkt)
        
        # Progress reporting every 100,000 packets
        # if pkt_count % 100000 == 0:
        #    print(f"{pkt_count} Finished...")
import pandas as pd
import numpy as np
import config
from scapy.all import PcapReader, PcapWriter, IP, TCP, UDP
from collections import defaultdict
import time
import struct
import os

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

# Load checkpoint
checkpoint_file = config.CHECKPOINT_FILE
checkpoint_interval = config.CHECKPOINT_INTERVAL

if os.path.exists(checkpoint_file):

    with open(checkpoint_file, "rb") as f:
        saved_pkt_count, write_count, output_size = struct.unpack(
            "QQQ",
            f.read(24)
        )

    print(
        f"Resume from packet {saved_pkt_count:,}, "
        f"write count {write_count:,}"
    )

    if os.path.exists(output_pcap):
        with open(output_pcap, "r+b") as f:
            f.truncate(output_size)

    resume = True

else:

    saved_pkt_count = 0
    write_count = 0
    resume = False

print("Start filtering benign packets...")

last_checkpoint_time = time.monotonic()

# Start filtering benign packets
with PcapReader(input_pcap) as pcap_in, \
    PcapWriter(output_pcap, append = resume, linktype = 1) as pcap_out:

    for pkt_count, pkt in enumerate(pcap_in, 1):
        
        if pkt_count <= saved_pkt_count:
            continue

        matched_bad_flow = False
        matched_notice_flow = False
        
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
        write_count = write_count + 1

        # Checkpointing
        if time.monotonic() - last_checkpoint_time >= checkpoint_interval:

                    pcap_out.flush()
                    output_size = os.path.getsize(output_pcap)

                    with open(checkpoint_file, "wb") as f:

                        f.write(
                            struct.pack(
                                "QQQ",
                                pkt_count,
                                write_count,
                                output_size
                            )
                        )

                    print(
                        f"Checkpoint: "
                        f"packet={pkt_count:,}, "
                        f"written={write_count:,}"
                    )

                    last_checkpoint_time = time.monotonic()

if os.path.exists(checkpoint_file):
    os.remove(checkpoint_file)
    
print(f"Filtered benign packets saved to {output_pcap}")
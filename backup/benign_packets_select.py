import pandas as pd
from scapy.all import PcapReader, PcapWriter, IP, TCP, UDP

# Load files
data_dir = 'data/original/'

csv_file_suspicious = data_dir + '20241119_anomalous_suspicious.csv'
df_suspicious = pd.read_csv(csv_file_suspicious, skipinitialspace=True)

csv_file_notice = data_dir + '20241119_notice.csv'
df_notice = pd.read_csv(csv_file_notice, skipinitialspace=True)

def normalize_value(value):
    if pd.isna(value):
        return None
    return value

bad_flows = set(zip(
    df_suspicious['srcIP'].map(normalize_value),
    df_suspicious['dstIP'].map(normalize_value),
    df_suspicious['srcPort'].map(normalize_value),
    df_suspicious['dstPort'].map(normalize_value),
))

# bad_flows = set(zip(df_suspicious['srcIP'], df_suspicious['dstIP'], df_suspicious['srcPort'], df_suspicious['dstPort']))

print(bad_flows)


# Define input and output pcap file paths in advance
input_pcap = data_dir + '202411191400.pcap'
output_pcap = 'output/benign_only.pcap'

print("Start filtering benign packets...")

def wildcard_match(pattern, value):
    return pattern is None or pattern == value

def matches(pattern, packet):
    p_src_ip, p_dst_ip, p_src_port, p_dst_port = pattern
    src_ip, dst_ip, src_port, dst_port = packet

    return (
        wildcard_match(p_src_ip, src_ip) and
        wildcard_match(p_dst_ip, dst_ip) and
        wildcard_match(p_src_port, src_port) and
        wildcard_match(p_dst_port, dst_port)
    )

# Start filtering benign packets
with PcapReader(input_pcap) as pcap_in, PcapWriter(output_pcap, append=False) as pcap_out:
    for pkt_count, pkt in enumerate(pcap_in, 1):
        # IPレイヤがあるパケットのみ対象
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
                src_port = None
                dst_port = None

            #if (src_ip, dst_ip, src_port, dst_port) in bad_flows:
            #if matches((src_ip, dst_ip, src_port, dst_port), bad_flows):
            #    print(src_ip, dst_ip, src_port, dst_port)
            #    continue

            matched_bad_flow = next((bad_flow for bad_flow in bad_flows if matches(bad_flow, (src_ip, dst_ip, src_port, dst_port))), None,)

            if matched_bad_flow is not None:
                print(matched_bad_flow)
                continue

        pcap_out.write(pkt)
        
        # Progress reporting every 100,000 packets
        if pkt_count % 100000 == 0:
            print(f"{pkt_count} Finished...")
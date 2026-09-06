from scapy.all import *
import time

@dataclass
class PacketInfo:
    ts: float
    length: int
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    ttl: int
    payload_size: int
    ## For TCP other will be None
    tcp_flags: Optional[int]
    #tcp_seq: Optional[int]
    #tcp_ack: Optional[int]
    #tcp_window: Optional[int]
    ## For UDP other will be None
    #udp_length: Optional[int]
    #udp_checksum: Optional[int]

# TCP, UDPのみでOKやと思われる．Layer3/4のプロトコルを指定してもいいかも．ICMP
def process_packets(flows, packet) -> None:
    
    if IP not in packet: 
        return None
    else: 
        ip = packet[IP]

    if packet.haslayer(TCP):
        tcp = packet[TCP]

        processed = PacketInfo(
            ts = float(packet.time),
            length = len(packet),
            src_ip = ip.src,
            dst_ip = ip.dst,
            protocol = "TCP",
            src_port = tcp.sport,
            dst_port = tcp.dport,
            ttl = ip.ttl,
            payload_size = len(tcp.payload),
            tcp_flags = int(tcp.flags),
        )

    elif packet.haslayer(UDP): 
        udp = packet[UDP]

        processed = PacketInfo(
            ts = float(packet.time),
            length = len(packet),
            src_ip = ip.src,
            dst_ip = ip.dst,
            protocol = "UDP",
            src_port = udp.sport,
            dst_port = udp.dport,
            ttl = ip.ttl,
            payload_size = len(udp.payload),
            tcp_flags = 0,
        )

    else:
        return None

    # flow update or create
    flow_key = (
        processed.src_ip, 
        processed.dst_ip, 
        processed.src_port, 
        processed.dst_port, 
        processed.protocol
        )

    if flow_key not in flows:
        flows[flow_key] = {
            "tcp_flags" : processed.tcp_flags,
            "bytes" : processed.length,
            "pkts": 1,
            "flow_duration": 1e-6,
            "start_time": processed.ts,
            "bytes_distributed": [processed.length],
            "flags_distributed": [processed.tcp_flags]
        }


    else:
        flows[flow_key]["tcp_flags"] += processed.tcp_flags
        flows[flow_key]["bytes"] += processed.length
        flows[flow_key]["pkts"] += 1
        flows[flow_key]["flow_duration"] = processed.ts - flows[flow_key].get("start_time", processed.ts)
        flows[flow_key]["bytes_distributed"].append(processed.length)
        flows[flow_key]["flags_distributed"].append(processed.tcp_flags)
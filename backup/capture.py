# capture.py
import time
from typing import Callable
from scapy.all import sniff, IP, TCP, UDP, ICMP
from detector import PacketEvent


def packet_to_event(pkt) -> PacketEvent:
    src_ip = None
    dst_ip = None
    protocol = "OTHER"
    src_port = None
    dst_port = None
    tcp_flags = None
    tcp_seq = None
    tcp_ack = None
    tcp_window = None
    tcp_payload_len = None
    ttl = None

    if IP in pkt:
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        ttl = int(pkt[IP].ttl)

    if TCP in pkt:
        protocol = "TCP"
        src_port = int(pkt[TCP].sport)
        dst_port = int(pkt[TCP].dport)
        tcp_flags = str(pkt[TCP].flags)
        tcp_seq = int(pkt[TCP].seq)
        tcp_ack = int(pkt[TCP].ack)
        tcp_window = int(pkt[TCP].window)
        tcp_payload_len = len(bytes(pkt[TCP].payload))
    elif UDP in pkt:
        protocol = "UDP"
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)
    elif ICMP in pkt:
        protocol = "ICMP"

    return PacketEvent(
        timestamp=time.time(),
        length=len(pkt),
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        tcp_seq=tcp_seq,
        tcp_ack=tcp_ack,
        tcp_window=tcp_window,
        tcp_payload_len=tcp_payload_len,
        ttl=ttl,
    )


def start_capture(
    iface: str,
    handler: Callable[[PacketEvent], None],
    bpf_filter: str | None = None,
    max_packets: int | None = None,
    ) -> None:
    
    def on_packet(pkt) -> None:
        try:
            event = packet_to_event(pkt)
            handler(event)
        except Exception as e:
            print(f"[capture error] {e}")

    sniff(
        iface = iface,
        prn = on_packet,
        filter = bpf_filter,
        count = max_packets or 0,
        store = False,
    )

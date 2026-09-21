from scapy.all import AsyncSniffer, IP
import time
from datetime import datetime
import threading
import pickle
import config

packet_count = {
    "192.168.100.101": 0,
    "192.168.100.102": 0,
    "192.168.100.103": 0,
    "192.168.100.104": 0,
    "192.168.100.105": 0,
    "192.168.100.106": 0,
    "192.168.100.107": 0,
    "192.168.100.108": 0,
}

lock = threading.Lock()
history = []

def packet_handler(packet):
    if IP in packet:
        src_ip = packet[IP].src
        if src_ip in packet_count:
            with lock:
                packet_count[src_ip] += 1


sniffer = AsyncSniffer(
    iface = config.NETWORK_INTERFACE,
    prn = packet_handler,
    store = False,
)

sniffer.start()

start_time = time.monotonic()

while time.monotonic() - start_time < config.STOP_TIME:

    time.sleep(1)

    with lock:
        history.append({
            "time": datetime.now(),
            "counts": dict(packet_count),
        })

        for ip in packet_count:
            packet_count[ip] = 0

sniffer.stop()

output_path = config.AMOUNT_PACKETS_DIR + f"time_{time.time()}_amount_packets.pkl"

with open(output_path, "wb") as file:
    pickle.dump(history, file, protocol = pickle.HIGHEST_PROTOCOL)
from scapy.all import AsyncSniffer, IP
import time
from datetime import datetime
import threading
import pickle
import config
import argparse

parser = argparse.ArgumentParser()
parser.add_argument("--start-time", type=float)
args = parser.parse_args()
start_epoch = args.start_time if args.start_time is not None else time.time()
start_clock = time.monotonic() + start_epoch - time.time()
end_clock = start_clock + config.STOP_TIME

packet_count = {ip: 0 for ip in config.PRIVATE_IP_LIST}

lock = threading.Lock()
history = []

def packet_handler(packet):
    if start_clock <= time.monotonic() < end_clock and IP in packet:
        source_ip = packet[IP].src
        if source_ip in packet_count:
            with lock:
                packet_count[source_ip] += 1


sniffer = AsyncSniffer(
    iface = config.NETWORK_INTERFACE,
    prn = packet_handler,
    store = False,
)

sniffer.start()

time.sleep(max(0.0, start_clock - time.monotonic()))

while time.monotonic() < end_clock:

    time.sleep(max(0.0, min(1.0, end_clock - time.monotonic())))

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

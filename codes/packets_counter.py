from scapy.all import AsyncSniffer, IP
import time
from datetime import datetime
import threading
import pickle
import config
import signal

packet_count = {ip: 0 for ip in config.PRIVATE_IP_LIST}

lock = threading.Lock()
history = []
stop_requested = False

def stop_counting(signum, frame):
    global stop_requested
    stop_requested = True


signal.signal(signal.SIGTERM, stop_counting)
signal.signal(signal.SIGINT, stop_counting)

def packet_handler(packet):
    if IP in packet:
        source_ip = packet[IP].src
        if source_ip in packet_count:
            with lock:
                packet_count[source_ip] += 1


def record_counts():
    with lock:
        history.append({
            "time": datetime.now(),
            "counts": dict(packet_count),
        })
        for ip in packet_count:
            packet_count[ip] = 0


sniffer = AsyncSniffer(
    iface = config.NETWORK_INTERFACE,
    prn = packet_handler,
    store = False,
)

sniffer.start()

try:
    while not stop_requested:
        time.sleep(1.0)
        if stop_requested:
            break
        record_counts()
finally:
    sniffer.stop()
    # Save the final interval, even when it is shorter than one second.
    record_counts()

    output_path = config.AMOUNT_PACKETS_DIR + f"time_{time.time()}_amount_packets.pkl"
    with open(output_path, "wb") as file:
        pickle.dump(history, file, protocol = pickle.HIGHEST_PROTOCOL)

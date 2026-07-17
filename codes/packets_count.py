from scapy.all import *
import time
from datetime import datetime
import os
import pickle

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

INTERVAL = 5  # seconds
END = 100

os.makedirs("./results", exist_ok = True)

output_path = "./results/packet_count_history.pkl"

def save_history(history, output_path):
    with open(output_path, "wb") as file:
        pickle.dump(history, file, protocol=pickle.HIGHEST_PROTOCOL)

def packet_handler(packet):
    if IP in packet:
        key = packet[IP].src

        if key in packet_count:
            packet_count[key] += 1

history = []

start_time = time.time()
end_time = start_time + END

while time.time() < end_time:
    remaining = end_time - time.time()
    
    if remaining > INTERVAL:
        timeout = INTERVAL
    else:
        timeout = remaining
    
    sniff(prn = packet_handler, store = False, timeout = timeout)

    data = dict(packet_count)

    for k in packet_count:
        packet_count[k] = 0

    history.append({
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "counts": data,
    })

# final save
save_history(history, output_path)


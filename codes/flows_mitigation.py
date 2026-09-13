import time
import socket
from scapy.all import *
import packets_to_flows as packets
import pandas as pd
import os
import config
import flows_detection
import threading
import psutil
import numpy as np
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from multiprocessing import get_context

WORKERS = 8
# Source IP -> observation window / saved model. Use windows with existing models.
SOURCE_WINDOWS = {
    "192.168.100.101": 1,
    "192.168.100.102": 5,
    "192.168.100.103": 10,
    "192.168.100.104": 1,
    "192.168.100.105": 5,
    "192.168.100.106": 10,
    "192.168.100.107": 1,
    "192.168.100.108": 5,
}


@lru_cache(maxsize=None)
def load_model(window):
    return flows_detection.load_model(window)


def detect_flows(flows_dict, window):
    cov, mean, std, tam, sigma, bytes_reference_profile, flags_reference_profile = load_model(window)

    cols_stat = ["tcp_flags", "bytes", "pkts", "flow_duration"]
    cols_info = ["bytes_distributed", "flags_distributed"]

    bin_edges_bytes = config.BYTES_BIN_EDGES
    bin_edges_flags = config.FLAGS_BIN_EDGES
    current_flows_stat = [
        [flow[col_stat] for col_stat in cols_stat]
        for flow in flows_dict.values()
    ]
    current_flows_info = [
        [flow[col_info] for col_info in cols_info]
        for flow in flows_dict.values()
    ]

    pred_stat = flows_detection.detection_flows_tam(
        cov, mean, std, tam, sigma, pd.DataFrame(current_flows_stat)
    )
    pred_info = flows_detection.detection_flows_info(
        pd.DataFrame(current_flows_info),
        bin_edges_bytes, bin_edges_flags,
        bytes_reference_profile, flags_reference_profile
    )
    return flows_detection.detection_model(
        pred_stat, pred_info, sigma, config.THRESHOLD_ALPHA
    )


def main():
    proc = psutil.Process(os.getpid())
    flows_dict = {source_ip: {} for source_ip in SOURCE_WINDOWS}
    lock = threading.Lock()
    ready = threading.Event()
    pred_list = []

    def packet_handler(packet):
        if IP in packet and packet[IP].src in flows_dict:
            with lock:
                packets.process_packets(flows_dict[packet[IP].src], packet)

    sniffer = AsyncSniffer(
        iface = config.NETWORK_INTERFACE,
        filter = "tcp or udp",
        prn = packet_handler,
        store = False,
        started_callback = ready.set
    )

    start_time_burden = time.perf_counter()
    start_mem = proc.memory_info().rss / (1024 * 1024)
    proc.cpu_percent(interval = None)

    with ProcessPoolExecutor(max_workers=WORKERS, mp_context=get_context("spawn")) as pool:
        pending = {}
        sniffer.start()
        try:
            if not ready.wait(5):
                if not sniffer.running:
                    sniffer.join()  # Raise the original capture startup error.
                raise RuntimeError("Packet capture did not start")
            start_time = time.monotonic()
            last_run = {source_ip: start_time for source_ip in SOURCE_WINDOWS}
            print("Capture ready")

            while True:
                time.sleep(0.01)
                if not sniffer.running:
                    sniffer.join()
                    raise RuntimeError("Packet capture stopped unexpectedly")
                now = time.monotonic()
                finished = now - start_time >= config.STOP_TIME
                if finished:
                    sniffer.stop()

                for future in list(pending):
                    if future.done():
                        source_ip = pending.pop(future)
                        pred = future.result()
                        print(source_ip, pred)
                        pred_list.extend(pred)

                for source_ip, window in SOURCE_WINDOWS.items():
                    if now - last_run[source_ip] < window:
                        continue
                    with lock:
                        snapshot = flows_dict[source_ip]
                        flows_dict[source_ip] = {}
                    last_run[source_ip] = now
                    if snapshot:
                        pending[pool.submit(detect_flows, snapshot, window)] = source_ip

                if finished:
                    break
        except KeyboardInterrupt:
            pass
        finally:
            if sniffer.running:
                sniffer.stop()

        for future, source_ip in pending.items():
            pred = future.result()
            print(source_ip, pred)
            pred_list.extend(pred)

    # Incomplete final windows are excluded from full-window model inference.
    remaining = sum(len(flows) for flows in flows_dict.values())
    if remaining:
        print(f"Unfinished-window flows excluded: {remaining}")

    end_time_burden = time.perf_counter()
    end_mem = proc.memory_info().rss / (1024 * 1024)
    cpu_usage = proc.cpu_percent(interval = None)
    
    # Calculate the detection score
    pred_array = np.array(pred_list, dtype = np.int8)
    true_array = np.zeros_like(pred_array, dtype = np.int8)
    if pred_list:
        flows_detection.accuracy(pred_array, true_array)

    # Calculate the CPU usage and the memory usage
    elapsed_time = end_time_burden - start_time_burden
    mem_difference = end_mem - start_mem

    print("\n--- Parent Process CPU and Memory Usage (workers excluded) ---")
    print(f"Time: {elapsed_time:.4f} seconds")
    print(f"Memory Change: {mem_difference:+.4f} MB (End: {end_mem:.4f} MB)")
    print(f"Average CPU Usage: {cpu_usage:.4f}%")


if __name__ == "__main__":
    main()

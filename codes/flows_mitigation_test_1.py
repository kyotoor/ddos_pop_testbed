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
import argparse
import threading

def main():
    proc = psutil.Process(os.getpid())
    start_time = time.time()
    flows_dict = {}
    lock = threading.Lock()
    ready = threading.Event()
    pred_list = []

    cov, mean, std, tam, sigma, bytes_reference_profile, flags_reference_profile = flows_detection.load_model(window_size)

    def packet_handler(packet):
        with lock:
            packets.process_packets(flows_dict, packet)

    cols_stat = ["tcp_flags", "bytes", "pkts", "flow_duration"]
    cols_info = ["bytes_distributed", "flags_distributed"]

    bin_edges_bytes = config.BYTES_BIN_EDGES
    bin_edges_flags = config.FLAGS_BIN_EDGES

    if window_size <= 0 or stop_time <= 0:
        raise ValueError("window_size and stop_time must be greater than 0")

    sniffer = AsyncSniffer(
        iface=network_interface,
        filter="tcp or udp",
        prn=packet_handler,
        store=False,
        started_callback=ready.set,
    )

    sniffer.start()

    if not ready.wait(timeout=5):
        raise RuntimeError("Packet capture did not start within 5 seconds")

    # 計測開始前にすでに集計されたデータは、今回の計測から外す
    with lock:
        flows_dict = {}
        start_time = time.monotonic()

    end_time = start_time + stop_time
    next_run = start_time + window_size

    while True:
        # 次の窓の終了予定、または全体の終了予定まで待つ
        wake_time = min(next_run, end_time)
        time.sleep(max(0.0, wake_time - time.monotonic()))

        finished = time.monotonic() >= end_time

        if finished:
            # 受信を止めてから、最後に残った辞書を取り出す
            sniffer.stop()

        # 現在の窓を取り出し、受信用の辞書を交換する
        with lock:
            current_flows = flows_dict
            flows_dict = {}

        # 空の窓では検知しない
        if current_flows:
            current_flows_stat = [
                [flow[col] for col in cols_stat]
                for flow in current_flows.values()
            ]

            current_flows_info = [
                [flow[col] for col in cols_info]
                for flow in current_flows.values()
            ]

            pred_stat = flows_detection.detection_flows_tam(
                cov,
                mean,
                std,
                tam,
                sigma,
                pd.DataFrame(current_flows_stat),
            )

            # pred_info = flows_detection.detection_flows_info(
            #     pd.DataFrame(current_flows_info),
            #     bin_edges_bytes,
            #     bin_edges_flags,
            #     bytes_reference_profile,
            #     flags_reference_profile,
            # )

            # pred = flows_detection.detection_model(
            #     pred_stat,
            #     pred_info,
            #     sigma,
            #     config.THRESHOLD_ALPHA,
            # )

            print(pred_stat)
            # pred_list.extend(pred)

        # 最後のデータを処理してから終了する
        if finished:
            break

        # 空の窓でも、次の予定時刻には進める
        next_run += window_size


if __name__ == "__main__":
    global window_size
    global ip
    global stop_time
    global network_interface

    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required = True)
    parser.add_argument("--window_size", required = True, type = float, default = 6)
    args = parser.parse_args()
    
    window_size = args.window_size
    ip = args.ip
    print(f"IP: {ip}, Window Size: {window_size}")

    stop_time = config.STOP_TIME
    network_interface = config.NETWORK_INTERFACE

    main()
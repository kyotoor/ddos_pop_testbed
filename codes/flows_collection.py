import time
from scapy.all import AsyncSniffer
import packets_to_flows as packets
import os
import config
import threading
import argparse
import pickle
import queue
from datetime import datetime
from pathlib import Path
from window_schedule import load_windows

windows = None
start_time = None

def main():
    run_start = start_time if start_time is not None else time.time()
    clock_start = time.monotonic() + run_start - time.time()
    duration = (len(windows) - 1) * config.INTERVAL if windows else stop_time
    end_time = clock_start + duration
    
    flow_dir = Path(config.FLOWS_DIR) / f"ip_{ip}"
    flow_dir.mkdir(parents=True, exist_ok=True)
    done_path = flow_dir / ".collection_done"
    done_path.unlink(missing_ok=True)

    flows_dict = {}
    lock = threading.Lock()
    ready = threading.Event()
    q = queue.Queue()
    amount_flows_list = []
    save_errors = []
 
    def packet_handler(packet):
        if not clock_start <= time.monotonic() < end_time:
            return
        with lock:
            packets.process_packets(flows_dict, packet)

    def save_worker():
        while True:
            item = q.get()

            if item is None:
                q.task_done()
                break
            
            batch_window, current_flows = item
            try:
                directory = flow_dir / f"window_{batch_window}"
                directory.mkdir(parents = True, exist_ok = True)
                file_path = directory / f"data_{time.monotonic_ns()}.pkl"
                tmp_file_path = file_path.with_suffix(".pkl.tmp")

                with tmp_file_path.open("wb") as f:
                    pickle.dump(current_flows, f, protocol = pickle.HIGHEST_PROTOCOL)
                os.replace(tmp_file_path, file_path)
            
            except Exception as error:
                save_errors.append(error)
            
            finally:
                q.task_done()

    source_filter = f"src host {ip}"
    syn_source_network = config.SYN_SOURCE_NETWORK_BY_IP.get(ip)
    if syn_source_network is not None:
        source_filter += f" or src net {syn_source_network}"

    sniffer = AsyncSniffer(
        iface = network_interface,
        filter= f"({source_filter}) and (tcp or udp)",
        prn = packet_handler,
        store = False,
        started_callback = ready.set,
    )

    worker = threading.Thread(target = save_worker)
    worker.start()
    try:
        sniffer.start()
        while not ready.wait(timeout=0.1):
            if sniffer.exception is not None:
                raise sniffer.exception
        time.sleep(max(0.0, clock_start - time.monotonic()))
        slot = max(0, int((time.monotonic() - clock_start) // config.INTERVAL)) if windows else 0
        if windows:
            slot = min(slot, len(windows) - 2)
        current_window = windows[slot] if windows else window_size
        print(f"IP: {ip}, Slot: {slot}, Window Size: {current_window}", flush=True)
        next_run = max(clock_start, time.monotonic()) + current_window

        while True:
            next_boundary = clock_start + (slot + 1) * config.INTERVAL if windows else end_time
            wake_time = min(next_run, next_boundary, end_time)
            time.sleep(max(0.0, wake_time - time.monotonic()))
            now = time.monotonic()
            finished = now >= end_time
            if finished:
                sniffer.stop()

            with lock:
                current_flows = flows_dict
                flows_dict = {}
            if current_flows:
                # Preserve the collection window while the writer runs asynchronously.
                #print(current_flows)
                q.put((current_window, current_flows))
                amount_flows_list.append({
                    "time": datetime.now(),
                    "counts": len(current_flows),
                    "window_size": current_window,
                })
            if save_errors:
                raise RuntimeError("Failed to save collected flows") from save_errors[0]
            if finished:
                break

            new_slot = max(0, int((now - clock_start) // config.INTERVAL)) if windows else 0
            if windows and new_slot != slot:
                slot = min(new_slot, len(windows) - 2)
                current_window = windows[slot]
                next_run = clock_start + slot * config.INTERVAL + current_window
                print(f"IP: {ip}, Slot: {slot}, Window Size: {current_window}", flush=True)
            else:
                next_run += current_window
    finally:
        try:
            if sniffer.running:
                sniffer.stop()
        finally:
            q.put(None)
            worker.join()
    if save_errors:
        raise RuntimeError("Failed to save collected flows") from save_errors[0]
    done_path.touch()

    #print(amount_flows_list)

    save_path = config.AMOUNT_FLOWS_DIR + f"ip_{ip}/time_{time.time()}_amount_flows"
    #print(amount_flows_list)
    with open(save_path + ".pkl", "wb") as file:
        pickle.dump(amount_flows_list, file, protocol = pickle.HIGHEST_PROTOCOL)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required = True)
    parser.add_argument("--window_size", type=float)
    parser.add_argument("--schedule", type=Path)
    parser.add_argument("--start-time", type=float)
    args = parser.parse_args()
    
    window_size = args.window_size
    ip = args.ip
    start_time = args.start_time
    windows = load_windows(args.schedule, ip) if window_size is None else None
    if window_size is not None and window_size not in config.NETFLOW_WINDOW_LIST:
        parser.error("--window_size must be a supported window size")
    print(f"IP: {ip}, {'Schedule: ' + str(args.schedule) if windows else 'Window Size: ' + str(window_size)}, Flow Collecting...")

    stop_time = config.STOP_TIME
    network_interface = config.NETWORK_INTERFACE

    main()

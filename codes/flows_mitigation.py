import time
import json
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
RESOURCE_INTERVAL = 0.1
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


def worker_started(pid_queue):
    pid_queue.put(os.getpid())


def detect_flows(flows_dict, window):
    cov, mean, std, tam, sigma, bytes_reference_profile, flags_reference_profile = load_model(window)
    frame = pd.DataFrame(flows_dict.values())
    current_flows_stat = frame[["tcp_flags", "bytes", "pkts", "flow_duration"]]
    current_flows_info = frame[["bytes_distributed", "flags_distributed"]]
    # TAM drops NaN rows internally; reject them rather than mislabel flow keys.
    if not np.isfinite(current_flows_stat.to_numpy()).all():
        raise ValueError("Non-finite flow statistics")

    pred_stat = flows_detection.detection_flows_tam(
        cov, mean, std, tam, sigma, current_flows_stat
    )
    pred_info = flows_detection.detection_flows_info(
        current_flows_info, config.BYTES_BIN_EDGES, config.FLAGS_BIN_EDGES,
        bytes_reference_profile, flags_reference_profile
    )
    pred = np.asarray(flows_detection.detection_model(
        pred_stat, pred_info, sigma, config.THRESHOLD_ALPHA
    ))
    if pred.shape != (len(flows_dict),):
        raise ValueError("Expected one prediction per flow key")
    return {"predictions": pred.tolist(), "flow_keys": list(flows_dict),
            "worker_pid": os.getpid()}


def main():
    proc = psutil.Process(os.getpid())
    # Integer window IDs are anchored to capture start, never to a late poll.
    window_ns = {ip: int(window * 1_000_000_000) for ip, window in SOURCE_WINDOWS.items()}
    stop_ns = int(config.STOP_TIME * 1_000_000_000)
    if not window_ns or min(window_ns.values()) <= 0 or stop_ns <= 0:
        raise ValueError("Observation windows and STOP_TIME must be positive")
    flows_dict = {source_ip: {} for source_ip in SOURCE_WINDOWS}
    closed = {ip: 0 for ip in SOURCE_WINDOWS}
    late_packets = {ip: 0 for ip in SOURCE_WINDOWS}
    lock = threading.Lock()
    ready = threading.Event()
    origin = {}
    pred_list = []

    def capture_started():
        origin["mono_ns"] = time.monotonic_ns()
        origin["wall_ns"] = time.time_ns()
        ready.set()

    def packet_handler(packet):
        if IP in packet and packet[IP].src in flows_dict:
            source_ip = packet[IP].src
            elapsed_ns = int(packet.time * 1_000_000_000) - origin["wall_ns"]
            if not 0 <= elapsed_ns < stop_ns:
                return
            index = elapsed_ns // window_ns[source_ip]
            with lock:
                if index < closed[source_ip]:
                    late_packets[source_ip] += 1
                else:
                    bucket = flows_dict[source_ip].setdefault(index, {})
                    packets.process_packets(bucket, packet)

    sniffer = AsyncSniffer(
        iface = config.NETWORK_INTERFACE,
        filter = "tcp or udp",
        prn = packet_handler,
        store = False,
        started_callback = capture_started
    )

    start_time_burden = time.perf_counter()
    context = get_context("spawn")
    pid_queue = context.SimpleQueue()
    processes = {proc.pid: proc}
    parent_cpu_start = sum(proc.cpu_times()[:2])
    cpu_previous = {}
    resource_samples = []
    last_sample = start_time_burden
    log_path = os.path.join(config.RESULTS_DIR, f"detection_{time.time_ns()}.jsonl")

    with open(log_path, "w") as log, ProcessPoolExecutor(
        max_workers=WORKERS, mp_context=context,
        initializer=worker_started, initargs=(pid_queue,)
    ) as pool:
        pending = {}
        skipped = {ip: 0 for ip in SOURCE_WINDOWS}

        def emit(record):
            log.write(json.dumps(record) + "\n")

        def sample_resources(force=False):
            nonlocal last_sample
            now = time.perf_counter()
            if now <= last_sample or (not force and now - last_sample < RESOURCE_INTERVAL):
                return
            # This is the only consumer; SimpleQueue has no feeder thread.
            while not pid_queue.empty():
                pid = pid_queue.get()
                processes[pid] = psutil.Process(pid)
            elapsed = now - start_time_burden
            for pid, process in processes.items():
                cpu = sum(process.cpu_times()[:2]) - (parent_cpu_start if pid == proc.pid else 0)
                previous_cpu, previous_time = cpu_previous.get(pid, (0, 0))
                interval = elapsed - previous_time
                row = dict(type="resource_sample", pid=pid, role="parent" if pid == proc.pid else "worker",
                           elapsed_s=elapsed, cpu_seconds=cpu,
                           cpu_percent=100*(cpu-previous_cpu)/interval if interval > 0 else 0.0,
                           rss_mb=process.memory_info().rss/(1024*1024))
                resource_samples.append(row)
                emit(row)
                cpu_previous[pid] = (cpu, elapsed)
            last_sample = now
            log.flush()

        def collect_finished():
            for source_ip, (future, metadata) in list(pending.items()):
                if not future.done():
                    continue
                result = future.result()
                for key, prediction in zip(result["flow_keys"], result["predictions"], strict=True):
                    emit(dict(type="prediction", **metadata, flow_key=key,
                              prediction=prediction, worker_pid=result["worker_pid"]))
                pred_list.extend(result["predictions"])
                print(source_ip, result["predictions"])
                del pending[source_ip]
            log.flush()

        sniffer.start()
        try:
            if not ready.wait(5):
                raise TimeoutError("Packet capture did not start")
            emit(dict(type="run", capture_start_unix_ns=origin["wall_ns"],
                      source_windows=SOURCE_WINDOWS, stop_time_s=config.STOP_TIME,
                      workers=WORKERS, resource_interval_s=RESOURCE_INTERVAL,
                      cpu_percent_basis="one_logical_cpu",
                      resource_scope="pool startup through final inference; excludes shutdown and scoring",
                      window_time_basis="packet capture timestamps; intervals [start, end)",
                      rss_note="Sampled RSS; sums count shared pages per process"))
            print(f"Capture ready; log: {log_path}")

            while True:
                time.sleep(0.01)
                collect_finished()
                sample_resources()
                if not sniffer.running:
                    sniffer.join()
                    if not pending:
                        break
                    continue
                elapsed_ns = min(time.monotonic_ns() - origin["mono_ns"], stop_ns)
                if elapsed_ns >= stop_ns:
                    sniffer.stop()

                for source_ip, window in SOURCE_WINDOWS.items():
                    complete = elapsed_ns // window_ns[source_ip]
                    with lock:
                        batches = [(index, flows_dict[source_ip].pop(index, {}))
                                   for index in range(closed[source_ip], complete)]
                        closed[source_ip] = complete
                    for index, snapshot in batches:
                        if source_ip in pending and pending[source_ip][0].done():
                            collect_finished()
                        metadata = dict(source_ip=source_ip, window_id=index, window_s=window,
                                        window_start_s=index*window_ns[source_ip]/1e9,
                                        window_end_s=(index+1)*window_ns[source_ip]/1e9,
                                        flow_count=len(snapshot))
                        if not snapshot:
                            status = "empty"
                        elif source_ip in pending:
                            # Close this window even when busy; never merge it into the next.
                            status = "skipped_busy"
                            skipped[source_ip] += 1
                        else:
                            pending[source_ip] = (pool.submit(detect_flows, snapshot, window), metadata)
                            status = "submitted"
                        emit(dict(type="window", **metadata, status=status,
                                  packet_count=sum(flow["pkts"] for flow in snapshot.values())))

        finally:
            if sniffer.running:
                sniffer.stop()

        sample_resources(force=True)  # Workers are still alive here.
        elapsed_time = last_sample - start_time_burden
        samples = pd.DataFrame(resource_samples)
        summary = samples.groupby("pid", as_index=False).agg(
            role=("role", "first"), cpu_seconds=("cpu_seconds", "last"), peak_rss_mb=("rss_mb", "max")
        )
        summary["elapsed_s"] = elapsed_time
        summary["avg_cpu_percent"] = 100 * summary["cpu_seconds"] / elapsed_time
        # Peak of simultaneous RSS sums, not sum of each process's peak.
        peak_total_rss = samples.groupby("elapsed_s")["rss_mb"].sum().max()
        print("\n--- CPU and Memory Usage (100% = one logical CPU) ---")
        print(summary.to_string(index=False))
        for row in summary.to_dict("records"):
            emit(dict(type="resource_summary", **row))
        cpu_total = float(summary["cpu_seconds"].sum())
        emit(dict(type="summary", elapsed_s=elapsed_time, cpu_seconds=cpu_total,
                  avg_cpu_percent=100*cpu_total/elapsed_time,
                  peak_total_rss_mb=peak_total_rss, skipped_windows=skipped,
                  late_packets=late_packets, unsubmitted_flows_at_stop={
                      ip: sum(len(flows) for flows in buckets.values())
                      for ip, buckets in flows_dict.items()}))
        print(f"Parent + workers sampled peak RSS: {peak_total_rss:.2f} MB")
    pid_queue.close()
    
    # Calculate the detection score
    pred_array = np.array(pred_list, dtype = np.int8)
    true_array = np.zeros_like(pred_array, dtype = np.int8)
    if pred_list:
        flows_detection.accuracy(pred_array, true_array)

    print(f"Time: {elapsed_time:.4f} seconds; evaluation log: {log_path}")


if __name__ == "__main__":
    main()

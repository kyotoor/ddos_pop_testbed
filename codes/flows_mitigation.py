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
from queue import Empty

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
    # TAM drops NaN rows internally; reject them rather than mislabel flow keys.
    if not np.isfinite(current_flows_stat).all():
        raise ValueError("Non-finite flow statistics")

    pred_stat = flows_detection.detection_flows_tam(
        cov, mean, std, tam, sigma, pd.DataFrame(current_flows_stat)
    )
    pred_info = flows_detection.detection_flows_info(
        pd.DataFrame(current_flows_info),
        bin_edges_bytes, bin_edges_flags,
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
    pid_queue = context.Queue()
    resources = {}
    last_sample = start_time_burden
    peak_total_rss = 0
    log_path = os.path.join(config.RESULTS_DIR, f"detection_{time.time_ns()}.jsonl")

    def track_process(pid, role):
        if pid not in resources:
            process = psutil.Process(pid)
            # Workers are created inside this measured run: include startup CPU.
            baseline = sum(process.cpu_times()[:2]) if role == "parent" else 0.0
            resources[pid] = dict(process=process, role=role, baseline=baseline,
                                  cpu=baseline, sampled_at=start_time_burden, peak_rss_mb=0.0)

    track_process(proc.pid, "parent")
    with open(log_path, "w") as log, ProcessPoolExecutor(
        max_workers=WORKERS, mp_context=context,
        initializer=worker_started, initargs=(pid_queue,)
    ) as pool:
        pending = {}
        skipped = {ip: 0 for ip in SOURCE_WINDOWS}

        def emit(record):
            log.write(json.dumps(record) + "\n")

        def sample_resources(force=False):
            nonlocal last_sample, peak_total_rss
            now = time.perf_counter()
            if not force and now - last_sample < RESOURCE_INTERVAL:
                return
            while True:
                try:
                    track_process(pid_queue.get_nowait(), "worker")
                except Empty:
                    break
            total_rss = 0.0
            for pid, stat in resources.items():
                try:
                    cpu = sum(stat["process"].cpu_times()[:2])
                    rss = stat["process"].memory_info().rss / (1024 * 1024)
                except psutil.NoSuchProcess:
                    continue
                elapsed = now - stat["sampled_at"]
                percent = 100 * (cpu - stat["cpu"]) / elapsed if elapsed > 0 else 0.0
                stat.update(cpu=cpu, sampled_at=now, peak_rss_mb=max(stat["peak_rss_mb"], rss))
                total_rss += rss
                emit(dict(type="resource_sample", pid=pid, role=stat["role"],
                          elapsed_s=now-start_time_burden, cpu_percent=percent, rss_mb=rss))
            # Simultaneous sampled sum, not the sum of independent process peaks.
            peak_total_rss = max(peak_total_rss, total_rss)
            last_sample = now
            log.flush()

        def collect_finished():
            for source_ip, (future, metadata) in list(pending.items()):
                if not future.done():
                    continue
                result = future.result()
                track_process(result["worker_pid"], "worker")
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
                if not sniffer.running:
                    sniffer.join()  # Raise the original capture startup error.
                raise RuntimeError("Packet capture did not start")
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
                if not sniffer.running:
                    sniffer.join()
                    raise RuntimeError("Packet capture stopped unexpectedly")
                elapsed_ns = min(time.monotonic_ns() - origin["mono_ns"], stop_ns)
                finished = elapsed_ns >= stop_ns
                if finished:
                    sniffer.stop()

                collect_finished()
                sample_resources()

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

                if finished:
                    break
        except KeyboardInterrupt:
            pass
        finally:
            if sniffer.running:
                sniffer.stop()

        # Keep measuring workers while the final submitted jobs finish.
        while pending:
            collect_finished()
            sample_resources()
            time.sleep(0.01)
        sample_resources(force=True)  # Workers are still alive here.
        elapsed_time = last_sample - start_time_burden
        cpu_total = 0.0
        print("\n--- CPU and Memory Usage (100% = one logical CPU) ---")
        for pid, stat in resources.items():
            cpu_seconds = stat["cpu"] - stat["baseline"]
            cpu_total += cpu_seconds
            average = 100 * cpu_seconds / elapsed_time if elapsed_time > 0 else 0.0
            emit(dict(type="resource_summary", pid=pid, role=stat["role"],
                      elapsed_s=elapsed_time, cpu_seconds=cpu_seconds,
                      avg_cpu_percent=average, peak_rss_mb=stat["peak_rss_mb"]))
            print(f"{stat['role']} PID {pid}: CPU {average:.2f}%, sampled peak RSS {stat['peak_rss_mb']:.2f} MB")
        emit(dict(type="summary", elapsed_s=elapsed_time, cpu_seconds=cpu_total,
                  avg_cpu_percent=100*cpu_total/elapsed_time if elapsed_time > 0 else 0.0,
                  peak_total_rss_mb=peak_total_rss, skipped_windows=skipped,
                  late_packets=late_packets, unsubmitted_flows_at_stop={
                      ip: sum(len(flows) for flows in buckets.values())
                      for ip, buckets in flows_dict.items()}))
        print(f"Parent + workers sampled peak RSS: {peak_total_rss:.2f} MB")
    pid_queue.close()
    pid_queue.join_thread()
    
    # Calculate the detection score
    pred_array = np.array(pred_list, dtype = np.int8)
    true_array = np.zeros_like(pred_array, dtype = np.int8)
    if pred_list:
        flows_detection.accuracy(pred_array, true_array)

    print(f"Time: {elapsed_time:.4f} seconds; evaluation log: {log_path}")


if __name__ == "__main__":
    main()

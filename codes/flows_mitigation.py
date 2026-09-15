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
    flows_dict = {}  # (source_ip, window_id) -> flows
    closed = {ip: 0 for ip in SOURCE_WINDOWS}
    late_packets = {ip: 0 for ip in SOURCE_WINDOWS}
    lock = threading.Lock()
    ready = threading.Event()
    origin = {}
    predictions = []
    skipped = []
    pending = {}

    def capture_started():
        origin["mono_ns"] = time.monotonic_ns()
        origin["wall_ns"] = time.time_ns()
        ready.set()

    def packet_handler(packet):
        if IP in packet and packet[IP].src in SOURCE_WINDOWS:
            source_ip = packet[IP].src
            elapsed_ns = int(packet.time * 1_000_000_000) - origin["wall_ns"]
            if not 0 <= elapsed_ns < stop_ns:
                return
            index = elapsed_ns // window_ns[source_ip]
            with lock:
                if index < closed[source_ip]:
                    late_packets[source_ip] += 1
                else:
                    bucket = flows_dict.setdefault((source_ip, index), {})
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
    parent_cpu_start = sum(proc.cpu_times()[:2])
    log_path = os.path.join(config.RESULTS_DIR, f"detection_{time.time_ns()}.json")

    def collect_finished():
        for source_ip, (job, index) in list(pending.items()):
            if job.ready():
                result = job.get()
                window = SOURCE_WINDOWS[source_ip]
                for key, prediction in zip(result["flow_keys"], result["predictions"], strict=True):
                    predictions.append(dict(
                        source_ip=source_ip, window_id=index, window_s=window,
                        window_start_s=index*window, window_end_s=(index+1)*window,
                        flow_key=key, prediction=prediction, worker_pid=result["worker_pid"]
                    ))
                print(source_ip, result["predictions"])
                del pending[source_ip]

    with context.Pool(
        WORKERS,
        initializer=worker_started, initargs=(pid_queue,)
    ) as pool:
        # Pool starts all workers up front, including workers that receive no jobs.
        processes = [proc] + [psutil.Process(pid_queue.get()) for _ in range(WORKERS)]
        sniffer.start()
        try:
            if not ready.wait(5):
                raise TimeoutError("Packet capture did not start")
            print(f"Capture ready; log: {log_path}")

            while sniffer.running or pending:
                time.sleep(0.01)
                collect_finished()
                if not sniffer.running:
                    sniffer.join()
                    continue
                elapsed_ns = min(time.monotonic_ns() - origin["mono_ns"], stop_ns)
                if elapsed_ns >= stop_ns:
                    sniffer.stop()

                with lock:
                    closed = {ip: elapsed_ns // width for ip, width in window_ns.items()}
                    batches = [(key, flows_dict.pop(key)) for key in sorted(flows_dict)
                               if key[1] < closed[key[0]]]
                for (source_ip, index), snapshot in batches:
                    collect_finished()
                    if source_ip in pending:
                        skipped.append(dict(source_ip=source_ip, window_id=index,
                                            flow_count=len(snapshot)))
                    else:
                        job = pool.apply_async(detect_flows, (snapshot, SOURCE_WINDOWS[source_ip]))
                        pending[source_ip] = (job, index)
            sniffer.join()
        finally:
            if sniffer.running:
                sniffer.stop()

        # Measure before closing the pool. 100% = one logical CPU; RSS is the end value.
        elapsed_time = time.perf_counter() - start_time_burden
        resources = []
        for process in processes:
            cpu = sum(process.cpu_times()[:2]) - (parent_cpu_start if process.pid == proc.pid else 0)
            resources.append(dict(pid=process.pid, role="parent" if process.pid == proc.pid else "worker",
                                  cpu_seconds=cpu, avg_cpu_percent=100*cpu/elapsed_time,
                                  rss_mb=process.memory_info().rss/(1024*1024)))
    pid_queue.close()

    remaining = {ip: 0 for ip in SOURCE_WINDOWS}
    for (source_ip, _), flows in flows_dict.items():
        remaining[source_ip] += len(flows)
    report = dict(capture_start_unix_ns=origin["wall_ns"], source_windows=SOURCE_WINDOWS,
                  elapsed_s=elapsed_time, predictions=predictions, resources=resources,
                  skipped_windows=skipped, late_packets=late_packets,
                  unsubmitted_flows_at_stop=remaining)
    with open(log_path, "w") as log:
        json.dump(report, log, indent=2)
    usage = pd.DataFrame(resources)
    print("\n--- CPU and Memory Usage (100% = one logical CPU; end RSS) ---")
    print(usage.to_string(index=False))
    print(f"Parent + workers: CPU {usage.avg_cpu_percent.sum():.2f}%, RSS {usage.rss_mb.sum():.2f} MB")

    # Calculate the detection score
    pred_array = np.array([row["prediction"] for row in predictions], dtype = np.int8)
    true_array = np.zeros_like(pred_array, dtype = np.int8)
    if predictions:
        flows_detection.accuracy(pred_array, true_array)

    print(f"Time: {elapsed_time:.4f} seconds; evaluation log: {log_path}")


if __name__ == "__main__":
    main()

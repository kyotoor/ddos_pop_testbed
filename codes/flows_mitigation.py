import time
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
from contextlib import ExitStack

UPDATE_INTERVAL = 15 * 60  # Seconds between window updates and CSV reports.
WINDOW_SIZES_FILE = None  # Set to "window_sizes.npy"; None uses SOURCE_WINDOWS.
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
WORKERS = len(SOURCE_WINDOWS)  # One dedicated worker per IP (8 here).


# A new period reloads the model even when the window size stays the same.
@lru_cache(maxsize=WORKERS)
def load_model(window, period_id):
    return flows_detection.load_model(window)


def worker_started(pid_queue, source_ip):
    pid_queue.put((os.getpid(), source_ip))


def detect_flows(flows_dict, window, period_id):
    cov, mean, std, tam, sigma, bytes_reference_profile, flags_reference_profile = load_model(window, period_id)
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
    return os.getpid(), pred.tolist()


def read_windows():
    # The .npy array follows the IP order in SOURCE_WINDOWS; values are seconds.
    values = list(SOURCE_WINDOWS.values()) if WINDOW_SIZES_FILE is None else np.load(WINDOW_SIZES_FILE)
    values = np.asarray(values, dtype=float)
    if values.shape != (len(SOURCE_WINDOWS),) or not np.isfinite(values).all() or (values <= 0).any():
        raise ValueError("Window sizes must contain one positive value per source IP")
    return {ip: int(value) if value.is_integer() else float(value)
            for ip, value in zip(SOURCE_WINDOWS, values, strict=True)}


def append_csv(rows, path):
    pd.DataFrame(rows).to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def main():
    period_ns = int(UPDATE_INTERVAL * 1_000_000_000)
    stop_ns = int(config.STOP_TIME * 1_000_000_000)
    if period_ns <= 0 or stop_ns <= 0:
        raise ValueError("UPDATE_INTERVAL and STOP_TIME must be positive")
    flows_dict = {}  # (period_id, source_ip, window_end_ns) -> flows
    periods = {}
    pending = {}     # source_ip -> (job, period_id)
    pred_list = []
    closed_ns = 0
    next_report = 0
    lock = threading.Lock()
    ready = threading.Event()
    origin = {}

    def get_period(period_id):
        # Called under lock. Each period keeps its own windows and labels.
        if period_id not in periods:
            periods[period_id] = dict(windows=read_windows(),
                                     labels={ip: [] for ip in SOURCE_WINDOWS},
                                     skipped={ip: 0 for ip in SOURCE_WINDOWS},
                                     late={ip: 0 for ip in SOURCE_WINDOWS})
        return periods[period_id]

    def capture_started():
        origin["mono_ns"] = time.monotonic_ns()
        origin["wall_ns"] = time.time_ns()
        ready.set()

    def packet_handler(packet):
        if IP not in packet or packet[IP].src not in SOURCE_WINDOWS:
            return
        elapsed = int(packet.time * 1_000_000_000) - origin["wall_ns"]
        if not 0 <= elapsed < stop_ns:
            return
        source_ip = packet[IP].src
        period_id = elapsed // period_ns
        with lock:
            if period_id < next_report:
                return
            period = get_period(period_id)
            width = int(period["windows"][source_ip] * 1_000_000_000)
            start = period_id * period_ns
            end = start + ((elapsed - start) // width + 1) * width
            if end <= closed_ns:
                period["late"][source_ip] += 1
            else:
                bucket = flows_dict.setdefault((period_id, source_ip, end), {})
                packets.process_packets(bucket, packet)

    def collect_finished():
        for source_ip, (job, period_id) in list(pending.items()):
            if job.ready():
                _, labels = job.get()
                periods[period_id]["labels"][source_ip].extend(labels)
                pred_list.extend(labels)
                del pending[source_ip]

    sniffer = AsyncSniffer(iface=config.NETWORK_INTERFACE, filter="tcp or udp",
                           prn=packet_handler, store=False, started_callback=capture_started)
    run_id = time.time_ns()
    flows_path = os.path.join(config.RESULTS_DIR, f"flows_{run_id}.csv")
    cpu_path = os.path.join(config.RESULTS_DIR, f"cpu_{run_id}.csv")
    context = get_context("spawn")
    pid_queue = context.SimpleQueue()
    parent = psutil.Process(os.getpid())

    with ExitStack() as stack:
        pools = {ip: stack.enter_context(context.Pool(
            1, initializer=worker_started, initargs=(pid_queue, ip)
        )) for ip in SOURCE_WINDOWS}
        worker_ips = dict(pid_queue.get() for _ in pools)
        processes = [parent] + [psutil.Process(pid) for pid in worker_ips]
        with lock:
            get_period(0)
        sniffer.start()
        try:
            if not ready.wait(5):
                raise TimeoutError("Packet capture did not start")
            cpu_previous = {p.pid: sum(p.cpu_times()[:2]) for p in processes}
            cpu_sample_start = time.monotonic_ns()
            next_cpu_report = period_ns
            print(f"Capture ready; update/report interval: {UPDATE_INTERVAL} seconds")

            def save_cpu():
                nonlocal cpu_sample_start
                now = time.monotonic_ns()
                duration = (now - cpu_sample_start) / 1e9
                if duration <= 0:
                    return
                rows = []
                for process in processes:
                    cpu = sum(process.cpu_times()[:2])
                    used = cpu - cpu_previous[process.pid]
                    rows.append(dict(sample_start_s=(cpu_sample_start-origin["mono_ns"])/1e9,
                                     sample_end_s=(now-origin["mono_ns"])/1e9,
                                     pid=process.pid, role="parent" if process.pid == parent.pid else "worker",
                                     source_ip=worker_ips.get(process.pid, "-"),
                                     cpu_seconds=used, cpu_percent=100*used/duration,
                                     rss_mb=process.memory_info().rss/(1024*1024)))
                    cpu_previous[process.pid] = cpu
                append_csv(rows, cpu_path)
                cpu_sample_start = now

            while sniffer.running or pending:
                time.sleep(0.01)
                collect_finished()
                now = time.monotonic_ns() - origin["mono_ns"]
                elapsed = min(now, stop_ns)
                if elapsed >= stop_ns and sniffer.running:
                    sniffer.stop()
                with lock:
                    closed_ns = elapsed
                    for period_id in range(next_report, (min(elapsed, stop_ns-1) // period_ns) + 1):
                        get_period(period_id)
                    batches = [(key, flows_dict.pop(key)) for key in sorted(flows_dict)
                               if min(key[2], (key[0]+1)*period_ns, stop_ns) <= elapsed]
                for (period_id, source_ip, end), snapshot in batches:
                    collect_finished()
                    period = periods[period_id]
                    # Skip busy-source windows and partial windows at an update/stop boundary.
                    if source_ip in pending or end > min((period_id+1)*period_ns, stop_ns):
                        period["skipped"][source_ip] += len(snapshot)
                    else:
                        job = pools[source_ip].apply_async(detect_flows, (snapshot, period["windows"][source_ip], period_id))
                        pending[source_ip] = (job, period_id)
                collect_finished()

                # CPU is sampled on schedule, even if the last inference is still running.
                if now >= next_cpu_report:
                    save_cpu()
                    next_cpu_report = (now // period_ns + 1) * period_ns
                # Finish each flow report only when its own inference results have arrived.
                while next_report * period_ns < stop_ns and min((next_report+1)*period_ns, stop_ns) <= elapsed:
                    if any(period_id == next_report for _, period_id in pending.values()):
                        break
                    with lock:
                        period = periods.pop(next_report)
                        start = next_report * period_ns / 1e9
                        end = min((next_report+1)*period_ns, stop_ns) / 1e9
                        next_report += 1
                    rows = [dict(period_start_s=start, period_end_s=end, source_ip=ip,
                                 window_s=period["windows"][ip], flow_count=len(labels),
                                 labels=" ".join(map(str, labels)), skipped_flows=period["skipped"][ip],
                                 late_packets=period["late"][ip])
                            for ip, labels in period["labels"].items()]
                    append_csv(rows, flows_path)
            sniffer.join()
            save_cpu()  # Also save the final partial interval and inference drain.
        finally:
            if sniffer.running:
                sniffer.stop()
    pid_queue.close()

    if pred_list:
        pred_array = np.array(pred_list, dtype=np.int8)
        flows_detection.accuracy(pred_array, np.zeros_like(pred_array))
    print(f"Saved: {flows_path}, {cpu_path}")
    samples = pd.read_csv(cpu_path)
    usage = samples.groupby(["pid", "role", "source_ip"], as_index=False).agg(
        cpu_seconds=("cpu_seconds", "sum"), rss_mb=("rss_mb", "last")
    )
    elapsed = samples["sample_end_s"].max() - samples["sample_start_s"].min()
    usage["avg_cpu_percent"] = 100 * usage["cpu_seconds"] / elapsed
    print("\n--- CPU and Memory Usage (100% = one logical CPU; final RSS) ---")
    print(usage[["pid", "role", "source_ip", "avg_cpu_percent", "rss_mb"]].to_string(
        index=False, float_format=lambda value: f"{value:.2f}"
    ))


if __name__ == "__main__":
    main()

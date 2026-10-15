import pickle
import os
from datetime import timedelta
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import config
import numpy as np
import pandas as pd

# flows figure
for ip in config.PRIVATE_IP_LIST:
    output_path = config.FIGURES_FLOWS_DIR + f"flows_{ip}.png"

    history_flows = []
    dir_path = config.AMOUNT_FLOWS_DIR + f"ip_{ip}/"

    for file in os.listdir(dir_path):
        if not file.endswith(".pkl"):
            continue
        with open(dir_path + file, "rb") as f:
            data = pickle.load(f)
        history_flows.append(data[:])

    flat = [item for batch in history_flows for item in batch]
    flat.sort(key=lambda item: item["time"])
    times = [item["time"] for item in flat]
    counts = [item["counts"] for item in flat]
    widths = [-timedelta(seconds=item["window_size"]) for item in flat]

    # 記録時刻を窓の終端として、収集窓の長さだけ左へ描く。
    plt.bar(times, counts, width=widths, align="edge")

    plt.xlabel("Time")
    plt.ylabel("Flows Count")
    plt.xticks(rotation = 45)
    plt.tight_layout()
    plt.savefig(output_path, dpi = 150)
    plt.close()
    
# packets figure
dir_pakets_path = config.AMOUNT_PACKETS_DIR
out_packets_path = config.FIGURES_PACKETS_DIR + "packets_count.png"
history_packets = []

for file in os.listdir(dir_pakets_path):
    with open(dir_pakets_path + file, "rb") as f:
        data = pickle.load(f)
    history_packets.extend(data[:])

history_packets.sort(key = lambda x: x["time"])
times = [x["time"] for x in history_packets]
ips = config.PRIVATE_IP_LIST

for ip in ips:
    counts = [x["counts"].get(ip, 0) for x in history_packets]

    plt.plot(
        times,
        counts,
        label = ip
    )

plt.xlabel("Time")
plt.ylabel("Packets Count")
plt.legend()
plt.grid()
plt.xticks(rotation = 45)
plt.tight_layout()
plt.savefig(out_packets_path, dpi = 150)
plt.close()

# mahalanobis distance figure
"""
for window in config.NETFLOW_WINDOW_LIST:
    load_path = config.MAHALANOBIS_DIR + f"md_normal_{window}.npy"
    output_path = config.FIGURES_MAHALANOBIS_DIR + f"md_histogram_{window}.png"

    md_normal = np.load(load_path)

    plt.hist(md_normal, bins = 2000, alpha = 0.7, rwidth = 0.8)
    plt.xlim(0, 150)
    plt.ylim(0, 100000)
    plt.xlabel("Mahalanobis Distance")
    plt.ylabel("Frequency")
    plt.title(f"Normal Distribution - Window {window}")
    plt.savefig(output_path, dpi = 150)
    plt.close()
"""

# CPU usage results output
dir_cpu_path = config.CPU_USAGE_DIR
np_cpu_result = np.zeros((10, 3), dtype = float)

fig, ax1 = plt.subplots(figsize=(10, 6))

for ip in ips:
    load_ip_path = config.CPU_USAGE_DIR + f"ip_{ip}/"
    files = os.listdir(load_ip_path)
    df_list = []
    
    for file in files:
        if file.endswith(".csv"):
            file_path = os.path.join(load_ip_path, file)
            file_timestamp = os.path.getmtime(file_path)
            file_datetime_utc = pd.to_datetime(file_timestamp, unit = "s", utc = False)
            file_datetime = file_datetime_utc - pd.Timedelta(hours = 9)
    
            load_csv = pd.read_csv(
                os.path.join(load_ip_path, file),
                sep = r"\s+",
                comment = "#",
                header = None,
                names = ["elapsed_seconds", "cpu_usage", "real_mb", "virtual_mb"],
            )
            
            total_elapsed = load_csv["elapsed_seconds"].iloc[-1]
            start_datetime = file_datetime + pd.to_timedelta(total_elapsed, unit = "s")

            load_csv["datetime"] = start_datetime - pd.to_timedelta(
                load_csv["elapsed_seconds"], unit="s"
            )

            df_list.append(load_csv)
            np_data = load_csv.to_numpy()
            # print(np_data.shape)
            # print("Average of CPU Usage for IP {}: {:.2f}%".format(ip, np_data[:, 1].mean()/20))
            # print("Median of CPU Usage for IP {}: {:.2f}%".format(ip, np.median(np_data[:, 1])/20))
            # print("p95 of CPU Usage for IP {}: {:.2f}%".format(ip, np.percentile(np_data[:, 1], 95)/20))

            np_cpu_result[config.PRIVATE_IP_LIST.index(ip), 0] = np_data[:, 1].mean()/20
            np_cpu_result[config.PRIVATE_IP_LIST.index(ip), 1] = np.median(np_data[:, 1])/20
            np_cpu_result[config.PRIVATE_IP_LIST.index(ip), 2] = np.percentile(np_data[:, 1], 95)/20

            ax1.plot(
                load_csv["datetime"],
                load_csv["cpu_usage"]/20,
                label = f"CPU ({ip})",
            )
            
    combined_df = pd.concat(df_list, ignore_index = True)

print(np_cpu_result)

ax1.set_xlabel("Time")
ax1.set_ylabel("CPU Usage (%)")
ax1.set_ylim(bottom = 0)
ax1.xaxis.set_major_locator(mdates.AutoDateLocator(minticks = 4, maxticks = 8))
ax1.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
ax1.ticklabel_format(axis = "y", style = "plain", useOffset = False)
ax1.legend(title = "IP", ncol = 2)
ax1.grid(alpha = 0.3)
fig.autofmt_xdate()
fig.tight_layout()
fig.savefig(os.path.join(config.FIGURES_CPU_USAGE_DIR, "cpu_usage.png"), dpi=300)
#print(combined_df.head())

# CPU usage graph




# CPU usage figure and relation of the packets
# dir_cpu_path = config.CPU_USAGE_DIR
# dir_pakets_path = config.AMOUNT_PACKETS_DIR
# history_packets = []

# for file in os.listdir(dir_pakets_path):
#     with open(dir_pakets_path + file, "rb") as f:
#         data = pickle.load(f)
#     history_packets.extend(data[:])
    
# history_packets.sort(key = lambda x: x["time"])
# times = [x["time"] for x in history_packets]
# ips = config.PRIVATE_IP_LIST

# for ip in ips:
#     load_ip_path = config.CPU_USAGE_DIR + f"ip_{ip}/"
#     files = os.listdir(load_ip_path)
#     df_list = []
    
#     for file in files:
#         if file.endswith(".csv"):
#             file_path = os.path.join(load_ip_path, file)
#             file_timestamp = os.path.getmtime(file_path)
#             file_datetime_utc = pd.to_datetime(file_timestamp, unit = "s", utc = False)
#             file_datetime = file_datetime_utc - pd.Timedelta(hours = 9)
    
#             load_csv = pd.read_csv(
#                 os.path.join(load_ip_path, file),
#                 sep = r"\s+",
#                 comment = "#",
#                 header = None,
#                 names = ["elapsed_seconds", "cpu_usage", "real_mb", "virtual_mb"],
#             )
            
#             total_elapsed = load_csv["elapsed_seconds"].iloc[-1]
#             start_datetime = file_datetime + pd.to_timedelta(total_elapsed, unit = "s")

#             load_csv["datetime"] = start_datetime - pd.to_timedelta(
#                 load_csv["elapsed_seconds"], unit="s"
#             )

#             df_list.append(load_csv)

#     combined_df = pd.concat(df_list, ignore_index = True)
#     counts = [x["counts"].get(ip, 0) for x in history_packets]
#     print("Average CPU Usage for IP {}: {:.2f}%".format(ip, combined_df["cpu_usage"].mean()/20))

#     fig, ax1 = plt.subplots(figsize=(10, 6))
#     ax1.bar(
#         times,
#         counts,
#         color="skyblue",
#         alpha=0.6,
#         width = 0.000005,
#         label=f"Packets ({ip})",
#     )
#     ax1.set_xlabel("Time")
#     ax1.set_ylabel("Packet Count", color="blue")
#     ax1.tick_params(axis="y", labelcolor="blue")

#     ax2 = ax1.twinx()
#     ax2.plot(
#         combined_df["datetime"],
#         combined_df["cpu_usage"],
#         color="red",
#         marker="o",
#         linewidth=2,
#         label=f"CPU ({ip})",
#     )
#     ax2.set_ylabel("CPU Usage (%)", color="red")
#     ax2.tick_params(axis="y", labelcolor="red")


#     plt.title(f"IP: {ip} - Packet Count vs CPU Usage")
#     h1, l1 = ax1.get_legend_handles_labels()
#     h2, l2 = ax2.get_legend_handles_labels()
#     ax1.legend(h1 + h2, l1 + l2, loc="upper left")
#     plt.tight_layout()
#     plt.savefig(config.FIGURES_CPU_USAGE_DIR + f"ip_{ip}_packet_cpu.png", dpi = 150)
#     plt.close()

# Queue length figure
queue_path = os.path.join(config.QUEUE_DIR, "queue_count.csv")
queue_data = pd.read_csv(queue_path, parse_dates=["timestamp"])
queue_data = queue_data.sort_values("timestamp")
queue_ip_labels = {ip.rsplit(".", 1)[-1]: ip for ip in config.PRIVATE_IP_LIST}

fig, ax = plt.subplots(figsize=(12, 6))
for column in queue_data.columns:
    if column == "timestamp":
        continue
    ax.plot(
        queue_data["timestamp"],
        queue_data[column],
        label=queue_ip_labels.get(column, column),
    )

ax.set_xlabel("Time")
ax.set_ylabel("Queued Flows")
ax.set_title("Flow Queue per IP")
ax.set_ylim(bottom=0)
ax.xaxis.set_major_locator(mdates.AutoDateLocator(minticks=4, maxticks=8))
ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
ax.ticklabel_format(axis="y", style="plain", useOffset=False)
ax.legend(title="IP", ncol=2)
ax.grid(alpha=0.3)
fig.autofmt_xdate()
fig.tight_layout()
fig.savefig(os.path.join(config.FIGURES_QUEUE_DIR, "queue_count.png"), dpi=150)
plt.close(fig)

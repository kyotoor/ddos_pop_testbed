import pickle
import os
import matplotlib.pyplot as plt
import config
import numpy as np

# flows figure
for ip in config.PRIVATE_IP_LIST:
    output_path = config.FIGURES_FLOWS_DIR + f"flows_{ip}.png"

    history_flows = []
    dir_path = config.AMOUNT_FLOWS_DIR + f"ip_{ip}/"

    for file in os.listdir(dir_path):
        with open(dir_path + file, "rb") as f:
            data = pickle.load(f)
        history_flows.append(data[:])

    flat = [item for batch in history_flows for item in batch]
    times = [item["time"] for item in flat]
    counts = [item["counts"] for item in flat]

    plt.bar(times, counts, width = 0.000005)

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
ips = history_packets[0]["counts"].keys()

for ip in ips:
    counts = [x["counts"][ip] for x in history_packets]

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

# CPU usage figure

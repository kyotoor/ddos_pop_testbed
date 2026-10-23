import pickle
import os
from datetime import timedelta
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import config
import numpy as np
import pandas as pd

# packets figure
dir_pakets_path = config.AMOUNT_PACKETS_DIR
out_packets_path = config.FIGURES_PACKETS_DIR + "packets_count_paper.png"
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

# Queue length figure
size = 50

queue_path = os.path.join(config.QUEUE_DIR, "queue_count.csv")
queue_data = pd.read_csv(queue_path, parse_dates=["timestamp"])
queue_data = queue_data.sort_values("timestamp")
queue_ip_labels = {ip.rsplit(".", 1)[-1]: ip for ip in config.PRIVATE_IP_LIST}

fig, ax = plt.subplots(figsize=(6, 6))
for column in queue_data.columns:
    if column == "timestamp":
        continue
    ax.plot(
        queue_data["timestamp"][:size],
        queue_data[column][:size],
        label=queue_ip_labels.get(column, column),
    )

ax.set_xlabel("Time")
ax.set_ylabel("Queued Flows")
#ax.set_title("Flow Queue per IP")
ax.axhline(y=2500, color="red", linestyle="--", linewidth=2, label=" Redirection Limit")
ax.set_ylim(bottom=0)
ax.xaxis.set_major_locator(mdates.AutoDateLocator(minticks=4, maxticks=8))
ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
ax.ticklabel_format(axis="y", style="plain", useOffset=False)
ax.legend(title="IP", ncol=2, loc="lower right")
ax.grid(alpha=0.3)
ax.tick_params(axis="x", labelbottom=False)
fig.autofmt_xdate()
fig.tight_layout()
fig.savefig(os.path.join(config.FIGURES_QUEUE_DIR, "queue_count_paper.png"), dpi=150)
plt.close(fig)

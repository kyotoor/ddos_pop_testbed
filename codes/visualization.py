import pickle
import os
import matplotlib.pyplot as plt
import config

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

    #print("Check", output_path)
    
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

#print("history_packets:", history_packets)
#print(history_packets)
    # print(data)
    # print(file)

# for ip in config.PRIVATE_IP_LIST:
#     output_path = config.FIGURES_DIR + f"packets_{ip}.png"

#     history_packets = []
#     dir_path = config.AMOUNT_PACKETS_DIR + f"ip_{ip}/"

#     for file in os.listdir(dir_path):
#         with open(dir_path + file, "rb") as f:
#             data = pickle.load(f)
#         history_packets.append(data[:])

#     flat = [item for batch in history_packets for item in batch]
#     times = [item["time"] for item in flat]
#     counts = [item["counts"] for item in flat]

#     plt.bar(times, counts, width = 0.000005)

#     plt.xlabel("Time")
#     plt.ylabel("Packets Counts")
#     plt.xticks(rotation = 45)
#     plt.tight_layout()
#     plt.savefig(output_path, dpi = 150)

# output_path = config.PACKET_COUNT_HISTOGRAM_OUTPUT

# with open(config.PACKET_COUNT_HISTORY_OUTPUT, "rb") as file:
#     history = pickle.load(file)

# ip_addresses = list(history[0]["counts"].keys()) if history else []

# # Extract time labels and packet counts for each IP
# times = [entry["time"] for entry in history]
# ip_data = {ip: [] for ip in ip_addresses}
# for entry in history:
#     for ip, count in entry["counts"].items():
#         ip_data[ip].append(count)

# # Create subplots with time on x-axis for each IP
# n_ips = len(ip_addresses)
# fig, axes = plt.subplots(n_ips, 1, figsize=(10, 3*n_ips))
# if n_ips == 1:
#     axes = [axes]

# for idx, ip in enumerate(ip_addresses):
#     axes[idx].bar(range(len(times)), ip_data[ip], label=ip, edgecolor="black", alpha=0.7)
#     axes[idx].set_title(f"Packet Count - {ip}")
#     axes[idx].set_xlabel("Time")
#     axes[idx].set_ylabel("Packet count")
#     axes[idx].set_ylim(0, 5000)
#     axes[idx].set_xticks(range(len(times)))
#     axes[idx].set_xticklabels(times, rotation=45, ha="right")
#     axes[idx].grid(axis="y", alpha=0.3)
#     axes[idx].legend()

# plt.tight_layout()
# plt.savefig(output_path, dpi=150)
# print(f"Saved to {output_path}")
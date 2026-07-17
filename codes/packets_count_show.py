import pickle
import os
import matplotlib.pyplot as plt

os.makedirs("./results", exist_ok = True)

output_path = "./results/packets_count_histogram.png"

with open("./results/packet_count_history.pkl", "rb") as file:
    history = pickle.load(file)

ip_addresses = list(history[0]["counts"].keys()) if history else []

# Extract time labels and packet counts for each IP
times = [entry["time"] for entry in history]
ip_data = {ip: [] for ip in ip_addresses}
for entry in history:
    for ip, count in entry["counts"].items():
        ip_data[ip].append(count)

# Create subplots with time on x-axis for each IP
n_ips = len(ip_addresses)
fig, axes = plt.subplots(n_ips, 1, figsize=(10, 3*n_ips))
if n_ips == 1:
    axes = [axes]

for idx, ip in enumerate(ip_addresses):
    axes[idx].bar(range(len(times)), ip_data[ip], label=ip, edgecolor="black", alpha=0.7)
    axes[idx].set_title(f"Packet Count - {ip}")
    axes[idx].set_xlabel("Time")
    axes[idx].set_ylabel("Packet count")
    axes[idx].set_ylim(0, 5000)
    axes[idx].set_xticks(range(len(times)))
    axes[idx].set_xticklabels(times, rotation=45, ha="right")
    axes[idx].grid(axis="y", alpha=0.3)
    axes[idx].legend()

plt.tight_layout()
plt.savefig(output_path, dpi=150)
print(f"Saved to {output_path}")
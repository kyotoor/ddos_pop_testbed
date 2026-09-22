import os
import numpy as np

## Directory

# Data
DATA_DIR = "data/"
ORIGINAL_DIR = "data/original/"
# Output
OUTPUT_DIR = "output/"
PCAP_DIR = "output/pcap/"
CSV_DIR = "output/csv/"
FLOWS_DIR = "output/flows/"
DETECTION_MODEL_DIR = "output/detection_model/"
CPU_USAGE_DIR = "output/cpu_usage/"
# Results
RESULTS_DIR = "results/"
FIGURES_DIR = "results/figures/"
FIGURES_FLOWS_DIR = "results/figures/flows/"
FIGURES_PACKETS_DIR = "results/figures/packets/"
FIGURES_CPU_USAGE_DIR = "results/figures/cpu_usage/"
FIGURES_MAHALANOBIS_DIR = "results/figures/mahalanobis/"
MAHALANOBIS_DIR = "results/mahalanobis/"
AMOUNT_FLOWS_DIR = "results/amount_flows/"
AMOUNT_PACKETS_DIR = "results/amount_packets/"
# Models
MODELS_DIR = "models/"
 
if not os.path.exists(DATA_DIR):
    os.makedirs(DATA_DIR)
if not os.path.exists(ORIGINAL_DIR):
    os.makedirs(ORIGINAL_DIR)

if not os.path.exists(OUTPUT_DIR):
    os.makedirs(OUTPUT_DIR)
if not os.path.exists(PCAP_DIR):
    os.makedirs(PCAP_DIR)
if not os.path.exists(CSV_DIR):
    os.makedirs(CSV_DIR)
if not os.path.exists(DETECTION_MODEL_DIR):
    os.makedirs(DETECTION_MODEL_DIR)
if not os.path.exists(FLOWS_DIR):
    os.makedirs(FLOWS_DIR)
if not os.path.exists(CPU_USAGE_DIR):
    os.makedirs(CPU_USAGE_DIR)

if not os.path.exists(RESULTS_DIR):
    os.makedirs(RESULTS_DIR)
if not os.path.exists(MAHALANOBIS_DIR):
    os.makedirs(MAHALANOBIS_DIR)
if not os.path.exists(AMOUNT_FLOWS_DIR):
    os.makedirs(AMOUNT_FLOWS_DIR)
if not os.path.exists(AMOUNT_PACKETS_DIR):
    os.makedirs(AMOUNT_PACKETS_DIR)
if not os.path.exists(FIGURES_DIR):
    os.makedirs(FIGURES_DIR)
if not os.path.exists(FIGURES_FLOWS_DIR):
    os.makedirs(FIGURES_FLOWS_DIR)
if not os.path.exists(FIGURES_PACKETS_DIR):
    os.makedirs(FIGURES_PACKETS_DIR)
if not os.path.exists(FIGURES_CPU_USAGE_DIR):
    os.makedirs(FIGURES_CPU_USAGE_DIR)
if not os.path.exists(FIGURES_MAHALANOBIS_DIR):
    os.makedirs(FIGURES_MAHALANOBIS_DIR)

if not os.path.exists(MODELS_DIR):
    os.makedirs(MODELS_DIR)

# Files input
CSV_FILE_SUSPICIOUS = ORIGINAL_DIR + "20241119_anomalous_suspicious.csv"
CSV_FILE_NOTICE = ORIGINAL_DIR + "20241119_notice.csv"
PCAP_FILE_INPUT = ORIGINAL_DIR + "202411191400.pcap"

# Filtering benign packets
CHECKPOINT_FILE = "checkpoint.bin"
CHECKPOINT_INTERVAL = 60

# Files output
PCAP_FILE_OUTPUT = PCAP_DIR + "benign_only.pcap"
CSV_FILE_SNIFF_OUTPUT = CSV_DIR + "benign_only_flow_sniff.csv"

DETECTION_RATE_OUTPUT = RESULTS_DIR + "detection_rate.csv"
DETECTION_CM_OUTPUT = RESULTS_DIR + "confusion_matrix.csv"
#PACKET_COUNT_HISTORY_OUTPUT = RESULTS_DIR + "packet_count_history.pkl"
#PACKET_COUNT_HISTOGRAM_OUTPUT = RESULTS_DIR + "packets_count_histogram.png"

# Variables
NETFLOW_WINDOW_LIST = [0.1, 0.2, 0.5, 1.0, 2.0, 4.0, 5.0, 6.0, 8.0, 10.0]
PRIVATE_IP_LIST = [
    "192.168.100.101",
    "192.168.100.102",
    "192.168.100.103",
    "192.168.100.104",
    "192.168.100.105",
    "192.168.100.106",
    "192.168.100.107",
    "192.168.100.108"
]

# Directories for flows collection and mitigation
for window in NETFLOW_WINDOW_LIST:
    if not os.path.exists(FLOWS_DIR + f"window_{window}/"):
        os.makedirs(FLOWS_DIR + f"window_{window}/")
        for ip in PRIVATE_IP_LIST:
            if not os.path.exists(FLOWS_DIR + f"window_{window}/ip_{ip}/"):
                os.makedirs(FLOWS_DIR + f"window_{window}/ip_{ip}/")

# Directories for CPU usage collection
for ip in PRIVATE_IP_LIST:
    if not os.path.exists(CPU_USAGE_DIR + f"ip_{ip}/"):
        os.makedirs(CPU_USAGE_DIR + f"ip_{ip}/")

# Directories for Mahalanobis distance results
# for window in NETFLOW_WINDOW_LIST:
#     if not os.path.exists(MAHALANOBIS_DIR + f"window_{window}/"):
#         os.makedirs(MAHALANOBIS_DIR + f"window_{window}/")

# Directories for amount of flows results
for ip in PRIVATE_IP_LIST:
    if not os.path.exists(AMOUNT_FLOWS_DIR + f"ip_{ip}/"):
        os.makedirs(AMOUNT_FLOWS_DIR + f"ip_{ip}/")

NETFLOW_WINDOW = 0.1
STOP_TIME = 100
# INTERVAL_SECOND = 60 * 15
INTERVAL_SECOND = 100
NETWORK_INTERFACE = "enp0s31f6"
THRESHOLD_ALPHA = 1

# Attack
TARGET_IP = "192.168.100.109"
TARGET_PORT = 80
INTERVAL = 5
TOTAL_DURATION = 100
END = 100

# Detection model
BYTES_BIN_EDGES = np.array([-np.inf, 10, 20, 30, 40, 50, 60, 100, 150, 200, np.inf])
FLAGS_BIN_EDGES = np.array([-np.inf, 0, 2, 4, 8, 16, 32, 64, 128, 256, np.inf])
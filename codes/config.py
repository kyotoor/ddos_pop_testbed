import os
import numpy as np

## Directory

# Data
DATA_DIR = "data/"
ORIGINAL_DIR = DATA_DIR + "original/"
CLOUDFLARE_DIR = DATA_DIR + "cloudflare/"
# Output
OUTPUT_DIR = "output/"
PCAP_DIR =OUTPUT_DIR + "pcap/"
CSV_DIR = OUTPUT_DIR + "csv/"
FLOWS_DIR = OUTPUT_DIR + "flows/"
DETECTION_MODEL_DIR = OUTPUT_DIR + "detection_model/"
ATTACK_SCHEDULER_DIR = OUTPUT_DIR + "attack_scheduler/"
PRIORITY_SHEDULER_DIR = OUTPUT_DIR + "priority_scheduler/"
# Results
RESULTS_DIR = "results/"
MAHALANOBIS_DIR = RESULTS_DIR + "mahalanobis/"
AMOUNT_FLOWS_DIR = RESULTS_DIR + "amount_flows/"
AMOUNT_PACKETS_DIR = RESULTS_DIR + "amount_packets/"
CPU_USAGE_DIR = RESULTS_DIR + "cpu_usage/"
QUEUE_DIR = RESULTS_DIR + "queue/"
PREDICTION_DIR = RESULTS_DIR + "prediction/"
# Figures
FIGURES_DIR = "figures/"
FIGURES_FLOWS_DIR = FIGURES_DIR + "flows/"
FIGURES_PACKETS_DIR = FIGURES_DIR + "packets/"
FIGURES_CPU_USAGE_DIR = FIGURES_DIR + "cpu_usage/"
FIGURES_MAHALANOBIS_DIR = FIGURES_DIR + "mahalanobis/"
FIGURES_QUEUE_DIR = FIGURES_DIR + "queue/"
# Models
PRIORITY_MODELS_DIR = "priority/"
 
# data
if not os.path.exists(DATA_DIR):
    os.makedirs(DATA_DIR)
if not os.path.exists(ORIGINAL_DIR):
    os.makedirs(ORIGINAL_DIR)
if not os.path.exists(CLOUDFLARE_DIR):
    os.makedirs(CLOUDFLARE_DIR)
# output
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
if not os.path.exists(ATTACK_SCHEDULER_DIR):
    os.makedirs(ATTACK_SCHEDULER_DIR)
if not os.path.exists(PRIORITY_SHEDULER_DIR):
    os.makedirs(PRIORITY_SHEDULER_DIR)
# results
if not os.path.exists(RESULTS_DIR):
    os.makedirs(RESULTS_DIR)
if not os.path.exists(MAHALANOBIS_DIR):
    os.makedirs(MAHALANOBIS_DIR)
if not os.path.exists(AMOUNT_FLOWS_DIR):
    os.makedirs(AMOUNT_FLOWS_DIR)
if not os.path.exists(AMOUNT_PACKETS_DIR):
    os.makedirs(AMOUNT_PACKETS_DIR)
if not os.path.exists(CPU_USAGE_DIR):
    os.makedirs(CPU_USAGE_DIR)
if not os.path.exists(QUEUE_DIR):
    os.makedirs(QUEUE_DIR)
if not os.path.exists(PREDICTION_DIR):
    os.makedirs(PREDICTION_DIR)
# figures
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
if not os.path.exists(FIGURES_QUEUE_DIR):
    os.makedirs(FIGURES_QUEUE_DIR)
# models
if not os.path.exists(PRIORITY_MODELS_DIR):
    os.makedirs(PRIORITY_MODELS_DIR)

# Files input
CSV_FILE_SUSPICIOUS = ORIGINAL_DIR + "20241119_anomalous_suspicious.csv"
CSV_FILE_NOTICE = ORIGINAL_DIR + "20241119_notice.csv"
PCAP_FILE_INPUT = ORIGINAL_DIR + "202411191400.pcap"

# Filtering benign packets
CHECKPOINT_FILE = "checkpoint.bin"
CHECKPOINT_INTERVAL = 60

# Files output
PCAP_FILE_OUTPUT = PCAP_DIR + "benign_only.pcap"
#CSV_FILE_SNIFF_OUTPUT = CSV_DIR + "benign_only_flow_sniff.csv"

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
    "192.168.100.108",
    "192.168.100.109",
    "192.168.100.110"
]

# Cloudflare ASN assigned to each attack source
CLOUDFLARE_ASN_BY_IP = {
    "192.168.100.101": 2516,
    "192.168.100.102": 3786,
    "192.168.100.103": 4788,
    "192.168.100.104": 4800,
    "192.168.100.105": 9318,
    "192.168.100.106": 17676,
    "192.168.100.107": 18403,
    "192.168.100.108": 45820,
    "192.168.100.109": 55410,
    "192.168.100.110": 55836,
}

# Directories for flows collection and mitigation
for ip in PRIVATE_IP_LIST:
    if not os.path.exists(FLOWS_DIR + f"ip_{ip}/"):
        os.makedirs(FLOWS_DIR + f"ip_{ip}/")
        for window in NETFLOW_WINDOW_LIST:
            if not os.path.exists(FLOWS_DIR + f"ip_{ip}/window_{window}/"):
                os.makedirs(FLOWS_DIR + f"ip_{ip}/window_{window}/")

# Directories for CPU usage collection
for ip in PRIVATE_IP_LIST:
    if not os.path.exists(CPU_USAGE_DIR + f"ip_{ip}/"):
        os.makedirs(CPU_USAGE_DIR + f"ip_{ip}/")

# Directories for amount of flows results
for ip in PRIVATE_IP_LIST:
    if not os.path.exists(AMOUNT_FLOWS_DIR + f"ip_{ip}/"):
        os.makedirs(AMOUNT_FLOWS_DIR + f"ip_{ip}/")

NETWORK_INTERFACE = "eth0"
THRESHOLD_ALPHA = 1

# Detection model
BYTES_BIN_EDGES = np.array([-np.inf, 10, 20, 30, 40, 50, 60, 100, 150, 200, np.inf])
FLAGS_BIN_EDGES = np.array([-np.inf, 0, 2, 4, 8, 16, 32, 64, 128, 256, np.inf])

# Attack Scheduler
ATTACK_START_INDEX = 10000
ASN_LIST = [2516, 3786, 4788, 4800, 9318, 17676, 18403, 45820, 55410, 55836]
ATTACK_LENGTH = 4 * 12
TARGET_IP = "192.168.100.111"
TARGET_PORT = 80
#INTERVAL = 15 * 60
INTERVAL = 5
TOTAL_DURATION = INTERVAL * ATTACK_LENGTH
STOP_TIME = TOTAL_DURATION
INTERVAL_SECOND = TOTAL_DURATION
ATTACK_SCALE = 100000

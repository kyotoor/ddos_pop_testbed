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

# Evaluation
EVALUATION_DIR = "evaluation/"
DETECTION_METHODS = ["mca", "divergence", "combined"]
PRIORITIES = ["small", "medium", "large", "lstm", "xgb_simple", "xgb", "ideal", "order"]
 
# data
os.makedirs(DATA_DIR, exist_ok = True)
os.makedirs(ORIGINAL_DIR, exist_ok = True)
os.makedirs(CLOUDFLARE_DIR, exist_ok = True)

# output
os.makedirs(OUTPUT_DIR, exist_ok = True)
os.makedirs(PCAP_DIR, exist_ok = True)
os.makedirs(CSV_DIR, exist_ok = True)
os.makedirs(DETECTION_MODEL_DIR, exist_ok = True)
os.makedirs(FLOWS_DIR, exist_ok = True)
os.makedirs(ATTACK_SCHEDULER_DIR, exist_ok = True)
os.makedirs(PRIORITY_SHEDULER_DIR, exist_ok = True)

# results
os.makedirs(RESULTS_DIR, exist_ok = True)
os.makedirs(MAHALANOBIS_DIR, exist_ok = True)
os.makedirs(AMOUNT_FLOWS_DIR, exist_ok = True)
os.makedirs(AMOUNT_PACKETS_DIR, exist_ok = True)
os.makedirs(CPU_USAGE_DIR, exist_ok = True)
os.makedirs(QUEUE_DIR, exist_ok = True)
os.makedirs(PREDICTION_DIR, exist_ok = True)

# figures
os.makedirs(FIGURES_DIR, exist_ok = True)
os.makedirs(FIGURES_FLOWS_DIR, exist_ok = True)
os.makedirs(FIGURES_PACKETS_DIR, exist_ok = True)
os.makedirs(FIGURES_CPU_USAGE_DIR, exist_ok = True)
os.makedirs(FIGURES_MAHALANOBIS_DIR, exist_ok = True)
os.makedirs(FIGURES_QUEUE_DIR, exist_ok = True)

# models
os.makedirs(PRIORITY_MODELS_DIR, exist_ok = True)

#evaluation
os.makedirs(EVALUATION_DIR, exist_ok = True)
    
# Files input
CSV_FILE_SUSPICIOUS = ORIGINAL_DIR + "20241119_anomalous_suspicious.csv"
CSV_FILE_NOTICE = ORIGINAL_DIR + "20241119_notice.csv"
PCAP_FILE_INPUT = ORIGINAL_DIR + "202411191400.pcap"

# Filtering benign packets
CHECKPOINT_FILE = "checkpoint.bin"
CHECKPOINT_INTERVAL = 60

# Files output
PCAP_FILE_OUTPUT = PCAP_DIR + "benign_only.pcap"

DETECTION_RATE_OUTPUT = RESULTS_DIR + "detection_rate.csv"
DETECTION_CM_OUTPUT = RESULTS_DIR + "confusion_matrix.csv"

# Variables
NETFLOW_WINDOW_LIST = [0.1, 0.2, 0.5, 1.0, 2.0, 4.0, 5.0, 6.0, 8.0, 10.0]
#NETFLOW_WINDOW_LIST = [1.0, 2.0, 4.0, 5.0, 6.0, 8.0, 10.0]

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

# Keep randomized SYN sources attributable to their original logical AS.
SYN_SOURCE_NETWORK_BY_IP = {
    ip: f"198.18.{index}.0/24"
    for index, ip in enumerate(PRIVATE_IP_LIST, start=1)
}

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

# Evaluation
for priority in PRIORITIES:
    if not os.path.exists(EVALUATION_DIR + f"{priority}/"):
        os.makedirs(EVALUATION_DIR + f"{priority}/")
        for method in DETECTION_METHODS:
            if not os.path.exists(EVALUATION_DIR + f"{priority}/{method}/"):
                os.makedirs(EVALUATION_DIR + f"{priority}/{method}/")

NETWORK_INTERFACE = "eth0"
THRESHOLD_ALPHA = 1
# Divergence threshold by window size (seconds).
THRESHOLD_DIVERGENCE = {
    0.1: 3.0,
    0.2: 3.0,
    0.5: 3.0,
    1.0: 3.0,
    2.0: 3.0,
    # 4.0: 1.5,
    # 5.0: 1.5,
    # 6.0: 1.5,
    # 8.0: 1.5,
    # 10.0: 1.5,
}

THRESHOLD_MCA = 90

# Detection model
# BYTES_BIN_EDGES = np.array([-np.inf, 10, 20, 30, 40, 50, 60, 100, 150, 200, np.inf])
# FLAGS_BIN_EDGES = np.array([-np.inf, 0, 2, 4, 8, 16, 32, 64, 128, 256, np.inf])
# Use 10 bins for both histograms.
BYTES_BIN_EDGES = np.array([-np.inf, 50, 56, 60, 64, 68, 72, 76, 80, 100, np.inf])
FLAGS_BIN_EDGES = np.array([-np.inf, 0.5, 1.5, 2.5, 4.5, 16.5, 17.5, 18.5, 20.5, 24.5, np.inf])

# Attack Scheduler 1 day
ATTACK_START_INDEX = 38523 # XGBRanker
#ATTACK_START_INDEX = 52286 # LSTM

# Attack Scheduler 3 days　Ranking MAE
#ATTACK_START_INDEX = 38373    # XGBRankerが最も優勢
# ATTACK_START_INDEX = 52286  # LSTMが最も優勢


ASN_LIST = [2516, 3786, 4788, 4800, 9318, 17676, 18403, 45820, 55410, 55836]
ATTACK_LENGTH = 4 * 24 * 1
TARGET_IP = "192.168.100.111"
TARGET_PORT = 80
#INTERVAL = 15 * 60
INTERVAL = 10
TOTAL_DURATION = INTERVAL * ATTACK_LENGTH
STOP_TIME = TOTAL_DURATION
INTERVAL_SECOND = TOTAL_DURATION
ATTACK_SCALE = 10000

# Evaluation
QUEUE_Y_MAX = 10000
QUEUE_THRESHOLDS = (6000, 6000, 6000)

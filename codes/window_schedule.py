"""Load the window sizes assigned to one private IP."""

import math
from pathlib import Path
import pickle
import config


SCHEDULE_LSTM = Path(config.PRIORITY_SHEDULER_DIR) / "window_schedule_lstm.pkl"
SCHEDULE_XGB = Path(config.PRIORITY_SHEDULER_DIR) / "window_schedule_xgb.pkl"
SCHEDULE_XGB_SIMPLE = Path(config.PRIORITY_SHEDULER_DIR) / "window_schedule_xgb_simple.pkl"
SCHEDULE_IDEAL = Path(config.PRIORITY_SHEDULER_DIR) / "window_schedule_ideal.pkl"

SCHEDULE_SMALL = Path(config.PRIORITY_SHEDULER_DIR) / "window_schedule_small.pkl"
SCHEDULE_LARGE = Path(config.PRIORITY_SHEDULER_DIR) / "window_schedule_large.pkl"
SCHEDULE_MEDIUM = Path(config.PRIORITY_SHEDULER_DIR) / "window_schedule_medium.pkl"
SCHEDULE_ORDER = Path(config.PRIORITY_SHEDULER_DIR) / "window_schedule_order.pkl"

def load_windows(path, ip):
    with open(path, "rb") as file:
        schedule = pickle.load(file)
    return schedule[ip]

# def load_windows(path, ip):
#     if not math.isfinite(config.INTERVAL) or config.INTERVAL <= 0:
#         raise ValueError("config.INTERVAL must be a finite positive number")
#     with Path(path).open("rb") as file:
#         schedule = pickle.load(file)
#     if not isinstance(schedule, dict) or ip not in schedule:
#         raise ValueError(f"Window schedule has no entry for {ip}")

#     values = schedule[ip]
#     if not isinstance(values, (list, tuple)) or len(values) < 2:
#         raise ValueError(f"Window schedule for {ip} needs at least two samples")
#     try:
#         windows = [float(value) for value in values]
#     except (TypeError, ValueError) as error:
#         raise ValueError(f"Window schedule for {ip} must contain numbers") from error
#     if any(not math.isfinite(value) or value <= 0 for value in windows):
#         raise ValueError(f"Window schedule for {ip} must contain finite positive values")
#     if any(value not in config.NETFLOW_WINDOW_LIST for value in windows):
#         raise ValueError(f"Window schedule for {ip} contains an unsupported window size")
    
#     return windows

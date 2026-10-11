"""Inspect Cloudflare data or save 12-hour value lists for each private IP."""

import argparse
from datetime import timedelta
from pathlib import Path
import pickle
from statistics import fmean
import config
import numpy as np


def load_data(directory):
    with (directory / "timestamps_list_layer7_ddos.pkl").open("rb") as file:
        timestamps = pickle.load(file)
    with (directory / "values_list_layer7_ddos.pkl").open("rb") as file:
        values = pickle.load(file)
    return timestamps, values

def load_priority():
    np_lr = np.load(config.PRIORITY_MODELS_DIR + "lr_out.npy", allow_pickle = True)
    np_simple_xgb = np.load(config.PRIORITY_MODELS_DIR + "xgbranker_simple_out.npy", allow_pickle = True)
    np_xgb = np.load(config.PRIORITY_MODELS_DIR + "xgbranker_out.npy", allow_pickle = True)

    print(np_lr.shape)
    print(np_simple_xgb.shape)
    print(np_xgb.shape)

    return np_lr, np_simple_xgb, np_xgb

if __name__ == "__main__":
    load_priority()
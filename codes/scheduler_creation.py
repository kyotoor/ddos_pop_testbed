"""Save attack values and window schedules for each private IP."""

import argparse
from datetime import timedelta
from pathlib import Path
import pickle
from statistics import fmean
import config
import numpy as np
from window_schedule import DEFAULT_SCHEDULE


def load_data(directory):
    directory = Path(config.CLOUDFLARE_DIR) / directory
    with (directory / "timestamps_list_layer7_ddos.pkl").open("rb") as file:
        timestamps = pickle.load(file)
    with (directory / "values_list_layer7_ddos.pkl").open("rb") as file:
        values = pickle.load(file)

    return timestamps, values

def load_priority():
    np_lr = np.load(config.PRIORITY_MODELS_DIR + "lr_out.npy", allow_pickle = True)
    np_simple_xgb = np.load(config.PRIORITY_MODELS_DIR + "xgbranker_simple_out.npy", allow_pickle = True)
    np_xgb = np.load(config.PRIORITY_MODELS_DIR + "xgbranker_out.npy", allow_pickle = True)

    return np_lr, np_simple_xgb, np_xgb


def create_window_schedule(ranks):
    ranks = np.asarray(ranks, dtype=float)
    expected_shape = (len(config.PRIVATE_IP_LIST), config.ATTACK_LENGTH + 1)
    if ranks.shape != expected_shape:
        raise ValueError(f"Priority ranks must have shape {expected_shape}, got {ranks.shape}")
    windows = np.asarray([0.1, 0.2, 0.5, 1.0, 2.0], dtype=float)
    rank_count = 2 * len(windows)
    if (not np.isfinite(ranks).all() or
            not np.equal(ranks, np.floor(ranks)).all() or
            np.any(ranks < 0) or np.any(ranks >= rank_count)):
        raise ValueError(f"Priority ranks must be integers from 0 to {rank_count - 1}")
    return {
        ip: windows[ranks[row].astype(int) // 2].tolist()
        for row, ip in enumerate(config.PRIVATE_IP_LIST)
    }

if __name__ == "__main__":
    np_lr, np_simple_xgb, np_xgb = load_priority()
    time_stamps, _ = load_data("2516")
    #print(len(time_stamps))
    time_stamps_test = time_stamps[-np_lr.shape[1]:]
    #print(len(time_stamps_test))

    out_put_dir = config.ATTACK_SCHEDULER_DIR
    asn_list = config.ASN_LIST
    start_index = config.ATTACK_START_INDEX
    attack_length = config.ATTACK_LENGTH
    end_index = start_index + attack_length + 1

    # Priority Scheduler
    np_lr_sheduled = np.argsort(np.argsort(-np_lr[:, start_index:end_index], axis=0), axis=0)
    #np_lr_sheduled = np_lr[:, start_index:end_index]
    np_simple_xgb_sheduled = np_simple_xgb[:, start_index:end_index]
    np_xgb_sheduled = np_xgb[:, start_index:end_index]

    window_schedule = create_window_schedule(np_xgb_sheduled)
    for ip in window_schedule:
        window_schedule[ip] = [0.5] * len(window_schedule[ip])

    #print(np_lr_sheduled.shape, np_simple_xgb_sheduled.shape, np_xgb_sheduled.shape)
    #print(np_lr_sheduled[:, 0], np_simple_xgb_sheduled[:, 0], np_xgb_sheduled[:, 0])

    print(window_schedule)

    np.save(config.PRIORITY_SHEDULER_DIR + "lr_out.npy", np_lr_sheduled, allow_pickle = True)
    np.save(config.PRIORITY_SHEDULER_DIR + "xgbranker_simple_out_scheduled.npy", np_simple_xgb_sheduled, allow_pickle = True)
    np.save(config.PRIORITY_SHEDULER_DIR + "xgbranker_out_scheduled.npy", np_xgb_sheduled, allow_pickle = True)
    with DEFAULT_SCHEDULE.open("wb") as file:
        pickle.dump(window_schedule, file, protocol=pickle.HIGHEST_PROTOCOL)
    print(f"Window schedule saved to {DEFAULT_SCHEDULE}")

    # Attack Scheduler
    for i, asn in enumerate(asn_list):
        timestamps, values = load_data(str(asn))
        
        values_test = values[-np_lr.shape[1]:]
        values_attack = values_test[start_index:end_index]

        timestamps_test = timestamps[-np_lr.shape[1]:]
        timestamps_attack = timestamps_test[start_index:end_index]

        #print(len(timestamps_attack), len(values_attack))


        save_path = out_put_dir + f"ip_{config.PRIVATE_IP_LIST[i]}_attack_scheduler.pkl"

        with open(save_path, "wb") as file:
            pickle.dump({
                "timestamps": timestamps_attack,
                "values": values_attack
            }, file, protocol = pickle.HIGHEST_PROTOCOL)









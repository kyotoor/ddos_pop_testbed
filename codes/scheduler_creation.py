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
    ranks = np.asarray(ranks, dtype = float)
    expected_shape = (len(config.PRIVATE_IP_LIST), config.ATTACK_LENGTH + 1)
    
    windows = np.asarray([0.1, 0.2, 0.5, 1.0, 2.0], dtype = float)
    rank_count = 2 * len(windows)
    
    return {
        ip: windows[ranks[row].astype(int) // 2].tolist()
        for row, ip in enumerate(config.PRIVATE_IP_LIST)
    }

if __name__ == "__main__":
    np_lr, np_simple_xgb, np_xgb = load_priority()
    time_stamps, _ = load_data("2516")
    time_stamps_test = time_stamps[-np_lr.shape[1]:]

    out_put_dir = config.ATTACK_SCHEDULER_DIR
    asn_list = config.ASN_LIST
    start_index = config.ATTACK_START_INDEX
    attack_length = config.ATTACK_LENGTH
    end_index = start_index + attack_length + 1
    print_test_index = 10

    ## Attack Scheduler
    values_all = np.zeros((len(asn_list), attack_length + 1))
    timestamps_all = np.zeros((len(asn_list), attack_length + 1), dtype = object)

    for i, asn in enumerate(asn_list):
        timestamps, values = load_data(str(asn))
        
        values_test = values[-np_lr.shape[1]:]
        values_attack = values_test[start_index:end_index]
        values_all[i] = values_attack

        timestamps_test = timestamps[-np_lr.shape[1]:]
        timestamps_attack = timestamps_test[start_index:end_index]
        timestamps_all[i] = timestamps_attack

        #print(len(timestamps_attack), len(values_attack))


        save_path = out_put_dir + f"ip_{config.PRIVATE_IP_LIST[i]}_attack_scheduler.pkl"

        with open(save_path, "wb") as file:
            pickle.dump({
                "timestamps": timestamps_attack,
                "values": values_attack
            }, file, protocol = pickle.HIGHEST_PROTOCOL)

    # Print attack values
    np.set_printoptions(precision = 4, suppress = True)
    print("Attacking value exmaple....")
    print(values_all[:, print_test_index])
    # print("Attacking timestamps exmaple...")
    # print(timestamps_all[:, 0])

    ## Priority Scheduler
    np_lr_sheduled = np.argsort(np.argsort(-np_lr[:, start_index:end_index], axis = 0), axis = 0)
    np_simple_xgb_sheduled = np_simple_xgb[:, start_index:end_index]
    np_xgb_sheduled = np_xgb[:, start_index:end_index]
    np_ideal_sheduled = np.argsort(np.argsort(-values_all, axis = 0), axis = 0)

    print("LSTM priority scheduler example...")
    print(np_lr_sheduled[:, print_test_index])
    print("Simple XGB priority scheduler example...")
    print(np_simple_xgb_sheduled[:, print_test_index])
    print("XGB priority scheduler example...")
    print(np_xgb_sheduled[:, print_test_index])
    print("Ideal priority scheduler example...")
    print(np_ideal_sheduled[:, print_test_index])

    window_schedule = create_window_schedule(np_ideal_sheduled)
    # for ip in window_schedule:
    #     window_schedule[ip] = [0.1] * len(window_schedule[ip])

    #print(np_lr_sheduled.shape, np_simple_xgb_sheduled.shape, np_xgb_sheduled.shape)
    #print(np_lr_sheduled[:, 0], np_simple_xgb_sheduled[:, 0], np_xgb_sheduled[:, 0])

    #print(window_schedule)

    window_schedule_ = create_window_schedule(np_ideal_sheduled)
    # for ip in window_schedule:
    #     window_schedule[ip] = [0.1] * len(window_schedule[ip])

    np.save(config.PRIORITY_SHEDULER_DIR + "lr_out.npy", np_lr_sheduled, allow_pickle = True)
    np.save(config.PRIORITY_SHEDULER_DIR + "xgbranker_simple_out_scheduled.npy", np_simple_xgb_sheduled, allow_pickle = True)
    np.save(config.PRIORITY_SHEDULER_DIR + "xgbranker_out_scheduled.npy", np_xgb_sheduled, allow_pickle = True)

    with DEFAULT_SCHEDULE.open("wb") as file:
        pickle.dump(window_schedule, file, protocol=pickle.HIGHEST_PROTOCOL)

    print(f"Window schedule saved to {DEFAULT_SCHEDULE}")










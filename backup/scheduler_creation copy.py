"""Save attack values and window schedules for each private IP."""

import argparse
from datetime import timedelta
from pathlib import Path
import pickle
from statistics import fmean
import config
import numpy as np
from window_schedule import SCHEDULE_LSTM, SCHEDULE_XGB, SCHEDULE_XGB_SIMPLE, SCHEDULE_IDEAL, SCHEDULE_SMALL, SCHEDULE_LARGE, SCHEDULE_MEDIUM, SCHEDULE_ORDER

def load_data(directory):
    directory = Path(config.CLOUDFLARE_DIR) / directory
    with (directory / "timestamps_list_layer7_ddos.pkl").open("rb") as file:
        timestamps = pickle.load(file)
    with (directory / "values_list_layer7_ddos.pkl").open("rb") as file:
        values = pickle.load(file)

    return timestamps, values

def load_priority():
    np_lstm = np.load(config.PRIORITY_MODELS_DIR + "simple_lstm_out.npy", allow_pickle = True)
    np_simple_xgb = np.load(config.PRIORITY_MODELS_DIR + "xgbranker_simple_out.npy", allow_pickle = True)
    np_xgb = np.load(config.PRIORITY_MODELS_DIR + "xgbranker_out.npy", allow_pickle = True)

    return np_lstm, np_simple_xgb, np_xgb


def create_window_schedule(ranks):
    ranks = np.asarray(ranks, dtype = float)
    expected_shape = (len(config.PRIVATE_IP_LIST), config.ATTACK_LENGTH + 1)
    
    windows = np.asarray([0.1, 0.2, 0.5, 1.0, 2.0], dtype = float)
    rank_count = 2 * len(windows)
    
    return {
        ip: windows[ranks[row].astype(int) // 2].tolist()
        for row, ip in enumerate(config.PRIVATE_IP_LIST)
    }

# def create_window_schedule_order(ranks):
#     ranks = np.asarray(ranks, dtype = float)
#     expected_shape = (len(config.PRIVATE_IP_LIST), config.ATTACK_LENGTH + 1)
    
#     windows = np.asarray([0.1, 0.2, 0.5, 1.0, 2.0, 4.0, 5.0, 6.0, 8.0, 10.0], dtype = float)
#     rank_count = len(windows)
    
#     return {
#         ip: windows[ranks[row].astype(int)].tolist()
#         for row, ip in enumerate(config.PRIVATE_IP_LIST)
#     }

if __name__ == "__main__":
    np_lstm, np_simple_xgb, np_xgb = load_priority()
    time_stamps, _ = load_data("2516")
    time_stamps_test = time_stamps[-np_lstm.shape[1]:]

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
        
        values_test = values[-np_lstm.shape[1]:]
        values_attack = values_test[start_index:end_index]
        values_all[i] = values_attack

        timestamps_test = timestamps[-np_lstm.shape[1]:]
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
    np_lstm_sheduled = np.argsort(np.argsort(-np_lstm[:, start_index:end_index], axis = 0), axis = 0)
    #np_simple_xgb_sheduled = np_simple_xgb[:, start_index:end_index]
    #np_xgb_sheduled = np_xgb[:, start_index:end_index]
    #np_ideal_sheduled = np.argsort(np.argsort(-values_all, axis = 0), axis = 0)

    np_simple_xgb_sheduled = np.argsort(np_simple_xgb[:, start_index:end_index], axis=0)
    np_xgb_sheduled = np.argsort(np_xgb[:, start_index:end_index], axis=0)
    #y_test = np.load("/Users/ryosuke-a/Desktop/source_as_ranking_ddos/processed_data/y_test.npy")
    #np_ideal_sheduled = np.argsort(y_test[:, 672 + start_index:672 + end_index], axis=0)

    print("LSTM priority scheduler example...")
    print(np_lstm_sheduled[:, print_test_index])
    print("Simple XGB priority scheduler example...")
    print(np_simple_xgb_sheduled[:, print_test_index])
    print("XGB priority scheduler example...")
    print(np_xgb_sheduled[:, print_test_index])
    # print("Ideal priority scheduler example...")
    # print(np_ideal_sheduled[:, print_test_index])

    window_schedule = create_window_schedule(np_ideal_sheduled)
    for ip in window_schedule:
        window_schedule[ip] = [0.1] * len(window_schedule[ip])

    window_schedule_lstm = create_window_schedule(np_lstm_sheduled)
    window_schedule_xgb = create_window_schedule(np_xgb_sheduled)
    window_schedule_xgb_simple = create_window_schedule(np_simple_xgb_sheduled)
    window_schedule_ideal = create_window_schedule(np_ideal_sheduled)
    window_schedule_small = {ip: [0.1] * len(window_schedule[ip]) for ip in window_schedule}
    window_schedule_large = {ip: [2.0] * len(window_schedule[ip]) for ip in window_schedule}
    window_schedule_medium = {ip: [0.5] * len(window_schedule[ip]) for ip in window_schedule}
    window_schedule_order = {
        ip: [float(window)] * (config.ATTACK_LENGTH + 1)
        for ip, window in zip(
            config.PRIVATE_IP_LIST,
            config.NETFLOW_WINDOW_LIST,
            strict=True,
        )
    }

    with SCHEDULE_LSTM.open("wb") as file:
        pickle.dump(window_schedule_lstm, file, protocol = pickle.HIGHEST_PROTOCOL)
    with SCHEDULE_XGB.open("wb") as file:
        pickle.dump(window_schedule_xgb, file, protocol = pickle.HIGHEST_PROTOCOL)
    with SCHEDULE_XGB_SIMPLE.open("wb") as file:
        pickle.dump(window_schedule_xgb_simple, file, protocol = pickle.HIGHEST_PROTOCOL)
    with SCHEDULE_IDEAL.open("wb") as file:
        pickle.dump(window_schedule_ideal, file, protocol = pickle.HIGHEST_PROTOCOL)
    with SCHEDULE_SMALL.open("wb") as file:
        pickle.dump(window_schedule_small, file, protocol = pickle.HIGHEST_PROTOCOL)
    with SCHEDULE_LARGE.open("wb") as file:
        pickle.dump(window_schedule_large, file, protocol = pickle.HIGHEST_PROTOCOL)
    with SCHEDULE_MEDIUM.open("wb") as file:
        pickle.dump(window_schedule_medium, file, protocol = pickle.HIGHEST_PROTOCOL)
    with SCHEDULE_ORDER.open("wb") as file:
        pickle.dump(window_schedule_order, file, protocol = pickle.HIGHEST_PROTOCOL)









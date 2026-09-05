import numpy as np
import matplotlib.pyplot as plt
import pandas as pd
import os
import config
import flows_detection

for i in range(0, len(config.NETFLOW_WINDOW_LIST), 1):

    # data load
    print("Creating the detection model for window size of " + str(config.NETFLOW_WINDOW_LIST[i]))
    data_path = config.CSV_DIR + f"benign_only_flow_pcap_{config.NETFLOW_WINDOW_LIST[i]}.csv"
    data_pd = pd.read_csv(data_path)
    print(data_pd.head())

    # statistical analysis
    data_pd_stat = data_pd[["tcp_flags", "bytes", "flow_duration"]]
    print(data_pd_stat.head())
    data_np = data_pd.to_numpy()

    # Training phase
    data_normalized, mean, std = flows_detection.normalize_data(data_np)
    coordinate, cov_length = flows_detection.coordinate_data(data_normalized)
    tam_data = flows_detection.tam_lower(data_normalized)
    cov = np.cov(tam_data, rowvar = False)

    profile_average = np.mean(tam_data, axis = 0)

    md_normal = []

    diff = tam_data - profile_average
    temp = diff @ np.linalg.pinv(cov)
    md_normal = np.sqrt(np.sum(temp * diff, axis = 1))
    sigma = np.std(md_normal, ddof = 1)

    plt.hist(md_normal, bins = 200)
    plt.xlabel("Mahalanobis Distance")
    plt.ylabel("Frequency")
    plt.xlim(-2, 40)
    plt.ylim(0, 100)

    plt.title("Distribution of Mahalanobis Distance for Benign Samples")
    plt.savefig(config.RESULTS_DIR + "md_histogram" + str(config.NETFLOW_WINDOW_LIST[i]) + ".png")
    plt.clf()

    np.save(config.DETECTION_MODEL_DIR + f"tam_{config.NETFLOW_WINDOW_LIST[i]}.npy", profile_average)
    np.save(config.DETECTION_MODEL_DIR + f"cov_{config.NETFLOW_WINDOW_LIST[i]}.npy", cov)
    np.save(config.DETECTION_MODEL_DIR + f"mean_{config.NETFLOW_WINDOW_LIST[i]}.npy", mean)
    np.save(config.DETECTION_MODEL_DIR + f"std_{config.NETFLOW_WINDOW_LIST[i]}.npy", std)
    np.save(config.DETECTION_MODEL_DIR + f"sigma_{config.NETFLOW_WINDOW_LIST[i]}.npy", sigma)

    # information model analysis
    data_pd_info = data_pd[["bytes_distributed", "flags_distributed"]]
    break


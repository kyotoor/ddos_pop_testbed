import numpy as np
import matplotlib.pyplot as plt
import pandas as pd
import os
import config
import flows_detection

# Data allocation
for i in range(0, len(config.NETFLOW_WINDOW_LIST), 1):
    data_path = config.CSV_DIR + f"benign_only_flow_pcap_{config.NETFLOW_WINDOW_LIST[i]}.csv"
    data_pd = pd.read_csv(data_path)
    data_pd_stat = data_pd[["tcp_flags", "bytes", "flow_duration"]]
    data_np = data_pd.to_numpy()

    # Training phase
    data_normalized, mean, std = flows_detection.normalize_data(data_np)
    coordinate, cov_length = flows_detection.coordinate_data(data_normalized)
    tam_data = flows_detection.tam_lower(data_normalized)
    cov = np.cov(tam_data, rowvar = False)

    profile_average = np.mean(tam_data, axis = 0)

    md_normal = []

    # For TEST calculating Mahalanobis distance for benign samples
    #md_normal_test = []

    #for j in range(0, tam_data.shape[0], 1):
    #    diff = tam_data[j] - profile_average
    #    diff = np.expand_dims(diff, axis = 1)
    #    md = np.sqrt(diff.T @ np.linalg.pinv(cov) @ diff)
    #    md_normal_test.append(md[0][0])

    diff = tam_data - profile_average
    temp = diff @ np.linalg.pinv(cov)
    md_normal = np.sqrt(np.sum(temp * diff, axis = 1))

    #print(md_normal[0:10])
    #print(md_normal_test[0:10])


    sigma = np.std(md_normal, ddof = 1)

    #print(sigma)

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
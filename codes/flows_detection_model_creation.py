import numpy as np
import matplotlib.pyplot as plt
import pandas as pd
import os
import config
import flows_detection
import ast
import kmedoids

for i in range(0, len(config.NETFLOW_WINDOW_LIST), 1):

    # data load
    print("Creating the detection model for window size of " + str(config.NETFLOW_WINDOW_LIST[i]))
    data_path = config.CSV_DIR + f"benign_only_flow_pcap_{config.NETFLOW_WINDOW_LIST[i]}.csv"
    data_pd = pd.read_csv(data_path)

    # statistical analysis
    print("Statistical analysis for window size of " + str(config.NETFLOW_WINDOW_LIST[i]))
    stat_cols = ["tcp_flags", "bytes", "pkts", "flow_duration"]
    data_pd_stat = data_pd[stat_cols]
    data_pd_stat = data_pd_stat.astype(float)
    data_np_stat = data_pd_stat.to_numpy()

    # Training phase
    data_normalized, mean, std = flows_detection.normalize_data(data_np_stat)
    coordinate, cov_length = flows_detection.coordinate_data(data_normalized)
    tam_data = flows_detection.tam_lower(data_normalized)
    cov = np.cov(tam_data, rowvar = False)

    profile_average = np.mean(tam_data, axis = 0)

    md_normal = []

    diff = tam_data - profile_average
    temp = diff @ np.linalg.inv(cov)
    md_normal = np.sqrt(np.sum(temp * diff, axis = 1))
    sigma = np.std(md_normal, ddof = 1)

    # plt.hist(md_normal)
    # plt.xlabel("Mahalanobis Distance")
    # plt.ylabel("Frequency")
    # #plt.xlim(-2, 40)
    # #plt.ylim(0, 100)

    # plt.title("Distribution of Mahalanobis Distance for Benign Samples")
    # plt.savefig(config.FIGURES_MAHALANOBIS_DIR + f"md_histogram_{config.NETFLOW_WINDOW_LIST[i]}.png")
    # plt.clf()

    # print(mean.shape, std.shape, profile_average.shape, cov.shape, sigma)
    np.save(config.MAHALANOBIS_DIR + f"md_normal_{config.NETFLOW_WINDOW_LIST[i]}.npy", md_normal)
    np.save(config.DETECTION_MODEL_DIR + f"tam_{config.NETFLOW_WINDOW_LIST[i]}.npy", profile_average)
    np.save(config.DETECTION_MODEL_DIR + f"cov_{config.NETFLOW_WINDOW_LIST[i]}.npy", cov)
    np.save(config.DETECTION_MODEL_DIR + f"mean_{config.NETFLOW_WINDOW_LIST[i]}.npy", mean)
    np.save(config.DETECTION_MODEL_DIR + f"std_{config.NETFLOW_WINDOW_LIST[i]}.npy", std)
    np.save(config.DETECTION_MODEL_DIR + f"sigma_{config.NETFLOW_WINDOW_LIST[i]}.npy", sigma)

    # information model analysis
    info_cols = ["bytes_distributed", "flags_distributed"]
    data_pd_info = data_pd[info_cols].map(ast.literal_eval)
    data_np_info = data_pd_info.to_numpy()

    bin_edges_bytes = config.BYTES_BIN_EDGES
    bin_edges_flags = config.FLAGS_BIN_EDGES

    bytes_hist = np.zeros((data_np_info.shape[0], len(bin_edges_bytes) - 1))
    flags_hist = np.zeros((data_np_info.shape[0], len(bin_edges_flags) - 1))

    for j in range(0, data_np_info.shape[0], 1):
        bytes_data = np.array(data_np_info[j, 0]).astype(float)
        flags_data = np.array(data_np_info[j, 1]).astype(float)
        
        bytes_hist_data, _ = np.histogram(data_np_info[j, 0], bins = bin_edges_bytes)
        flags_hist_data, _ = np.histogram(data_np_info[j, 1], bins = bin_edges_flags)

        p_bytes = bytes_hist_data / bytes_hist_data.sum()
        p_flags = flags_hist_data / flags_hist_data.sum()

        bytes_hist[j, :] = p_bytes
        flags_hist[j, :] = p_flags

    bytes_hist_sample = np.unique(bytes_hist, axis=0)
    flags_hist_sample = np.unique(flags_hist, axis=0)

    bytes_kmedoids = kmedoids.KMedoids(
        n_clusters = 3,
        metric = "euclidean",
        method = "fasterpam",
        random_state = 0
    )

    flags_kmedoids = kmedoids.KMedoids(
        n_clusters = 3,
        metric = "euclidean",
        method = "fasterpam",
        random_state = 0
    )

    print("Clustering from " + str(bytes_hist_sample.shape[0]) + " samples for bytes distribution")
    print("Clustering from " + str(flags_hist_sample.shape[0]) + " samples for flags distribution")

    bytes_kmedoids.fit(bytes_hist_sample)
    flags_kmedoids.fit(flags_hist_sample)

    bytes_medoid_indices = bytes_kmedoids.medoid_indices_
    flags_medoid_indices = flags_kmedoids.medoid_indices_

    bytes_reference_profiles = bytes_hist_sample[bytes_medoid_indices]
    flags_reference_profiles = flags_hist_sample[flags_medoid_indices]

    np.save(config.DETECTION_MODEL_DIR + f"bytes_reference_profiles_{config.NETFLOW_WINDOW_LIST[i]}.npy", bytes_reference_profiles)
    np.save(config.DETECTION_MODEL_DIR + f"flags_reference_profiles_{config.NETFLOW_WINDOW_LIST[i]}.npy", flags_reference_profiles)

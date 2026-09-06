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

    # print(mean.shape, std.shape, profile_average.shape, cov.shape, sigma)

    np.save(config.DETECTION_MODEL_DIR + f"tam_{config.NETFLOW_WINDOW_LIST[i]}.npy", profile_average)
    np.save(config.DETECTION_MODEL_DIR + f"cov_{config.NETFLOW_WINDOW_LIST[i]}.npy", cov)
    np.save(config.DETECTION_MODEL_DIR + f"mean_{config.NETFLOW_WINDOW_LIST[i]}.npy", mean)
    np.save(config.DETECTION_MODEL_DIR + f"std_{config.NETFLOW_WINDOW_LIST[i]}.npy", std)
    np.save(config.DETECTION_MODEL_DIR + f"sigma_{config.NETFLOW_WINDOW_LIST[i]}.npy", sigma)

    # information model analysis
    #print("Information model analysis for window size of " + str(config.NETFLOW_WINDOW_LIST[i]))
    info_cols = ["bytes_distributed", "flags_distributed"]
    data_pd_info = data_pd[info_cols].map(ast.literal_eval)
    data_np_info = data_pd_info.to_numpy()

    #bytes_values = np.concatenate(data_np_info[:, 0]).astype(float)
    #flags_values = np.concatenate(data_np_info[:, 1]).astype(float)
    #print("Bytes values:", np.min(bytes_values), np.max(bytes_values), np.mean(bytes_values), np.std(bytes_values))
    #print("Flags values:", np.min(flags_values), np.max(flags_values), np.mean(flags_values), np.std(flags_values))

    bin_edges_bytes = config.BYTES_BIN_EDGES
    bin_edges_flags = config.FLAGS_BIN_EDGES
    # bin_edges_flags = np.histogram_bin_edges(flags_values, bins = 10)
    # bin_edges_bytes = np.histogram_bin_edges(bytes_values, bins = "fd")
    # bin_edges_flags = np.histogram_bin_edges(flags_values, bins = "fd")

    # print("Bin edges for bytes distribution:" + str(bin_edges_bytes))
    # print("Bin edges for flags distribution:" + str(bin_edges_flags))

    # np.save(config.DETECTION_MODEL_DIR + f"bin_edges_bytes_{config.NETFLOW_WINDOW_LIST[i]}.npy", bin_edges_bytes)
    # np.save(config.DETECTION_MODEL_DIR + f"bin_edges_flags_{config.NETFLOW_WINDOW_LIST[i]}.npy", bin_edges_flags)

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

    # k-medoids clustering
    # rng = np.random.default_rng(0)

    # indices = rng.choice(
    #     bytes_hist.shape[0],
    #     size = 10000,
    #     replace = False
    # )

    # bytes_hist_sample = bytes_hist[indices]
    # flags_hist_sample = flags_hist[indices]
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

    # print("Flags histogram samples:")
    # print(flags_hist_sample)

    bytes_kmedoids.fit(bytes_hist_sample)
    flags_kmedoids.fit(flags_hist_sample)

    bytes_medoid_indices = bytes_kmedoids.medoid_indices_
    flags_medoid_indices = flags_kmedoids.medoid_indices_

    bytes_reference_profiles = bytes_hist_sample[bytes_medoid_indices]
    flags_reference_profiles = flags_hist_sample[flags_medoid_indices]

    print("Reference profiles for bytes distribution:")
    print(bytes_reference_profiles)
    print("Reference profiles for flags distribution:")
    print(flags_reference_profiles)

    np.save(config.DETECTION_MODEL_DIR + f"bytes_reference_profiles_{config.NETFLOW_WINDOW_LIST[i]}.npy", bytes_reference_profiles)
    np.save(config.DETECTION_MODEL_DIR + f"flags_reference_profiles_{config.NETFLOW_WINDOW_LIST[i]}.npy", flags_reference_profiles)

    break

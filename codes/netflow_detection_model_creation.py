import numpy as np
import matplotlib.pyplot as plt
import pandas as pd
import os
import config

# Normalize data
def normalize_data(data):
    mean = data.mean(axis = 0)
    std = data.std(axis = 0, ddof = 1)
    data_normalized = (data - mean) / std
    return data_normalized, mean, std 

# Cartesian coordinate
def coordinate_data(data):
    area_length = data.shape[1]
    cov_length = int(1 / 2 * (1 + (area_length - 1)) * (area_length - 1))
    coordinate = np.zeros((cov_length, 2), "int8")
    index = 0
    for j in range(1, area_length, 1):
        for k in range(j, area_length, 1):
            coordinate[index] = np.array([k, j-1])
            index = index + 1
    return coordinate, cov_length

# TAM lower
def tam_lower(data):
    tam = np.zeros((data.shape[0], cov_length),  "float32")
    for i in range(0, data.shape[0], 1):
        for j in range(0, cov_length, 1):
            tam[i, j] = data[i, coordinate[j, 0]].copy() * data[i, coordinate[j, 1]].copy() / 2
    return tam

# Calc Covariance of TAM using lower TAM.
def covariance(tam):
    cov = np.cov(tam, ddof = 1)
    return cov

# Data allocation
for i in range(0, len(config.NETFLOW_WINDOW_LIST), 1):
    data_path = config.CSV_DIR + f"benign_only_flow_pcap_{config.NETFLOW_WINDOW_LIST[i]}.csv"
    data_pd = pd.read_csv(data_path)
    data_np = data_pd.to_numpy()

    # Training phase
    data_normalized, mean, std = normalize_data(data_np)
    coordinate, cov_length = coordinate_data(data_normalized)
    tam_data = tam_lower(data_normalized)
    cov = np.cov(tam_data, rowvar = False)

    profile_average = np.mean(tam_data, axis = 0)

    md_normal = []

    for i in range(0, tam_data.shape[0], 1):
        diff = tam_data[i] - profile_average
        diff = np.expand_dims(diff, axis = 1)
        md = np.sqrt(diff.T @ np.linalg.pinv(cov) @ diff)
        md_normal.append(md[0][0])

    plt.hist(md_normal, bins = 200)
    plt.xlabel("Mahalanobis Distance")
    plt.ylabel("Frequency")
    plt.title("Distribution of Mahalanobis Distance for Benign Samples")
    plt.savefig(config.RESULTS_DIR + "md_histogram" + str(config.NETFLOW_WINDOW_LIST[i]) + ".png")

    np.save(config.DETECTION_MODEL_DIR + f"mean_{config.NETFLOW_WINDOW_LIST[i]}.npy", profile_average)
    np.save(config.DETECTION_MODEL_DIR + f"cov_{config.NETFLOW_WINDOW_LIST[i]}.npy", cov)
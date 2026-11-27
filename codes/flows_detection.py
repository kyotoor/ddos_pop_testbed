import config
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from dit import Distribution
from dit.divergences import renyi_divergence
import ast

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
    coordinate, cov_length = coordinate_data(data)
    tam = np.zeros((data.shape[0], cov_length),  "float32")
    for i in range(0, data.shape[0], 1):
        for j in range(0, cov_length, 1):
            tam[i, j] = data[i, coordinate[j, 0]].copy() * data[i, coordinate[j, 1]].copy() / 2
    return tam

# Calc Covariance of TAM using lower TAM.
def covariance(tam):
    cov = np.cov(tam, ddof = 1)
    return cov

def load_model(model_selection):
    # load and prepare model
    cov_path = config.DETECTION_MODEL_DIR + "cov_" + str(model_selection) + ".npy"
    mean_path = config.DETECTION_MODEL_DIR + "mean_" + str(model_selection) + ".npy"
    std_path = config.DETECTION_MODEL_DIR + "std_" + str(model_selection) + ".npy"
    tam_path = config.DETECTION_MODEL_DIR + "tam_" + str(model_selection) + ".npy"
    sigma_path = config.DETECTION_MODEL_DIR + "sigma_" + str(model_selection) + ".npy"

    # bytes_distributed_path = config.DETECTION_MODEL_DIR + "bin_edges_bytes_" + str(model_selection) + ".npy"
    # flags_distributed_path = config.DETECTION_MODEL_DIR + "bin_edges_flags_" + str(model_selection) + ".npy"
    bytes_reference_path = config.DETECTION_MODEL_DIR + "bytes_reference_profiles_" + str(model_selection) + ".npy"
    flags_reference_path = config.DETECTION_MODEL_DIR + "flags_reference_profiles_" + str(model_selection) + ".npy"

    cov = np.load(cov_path)
    mean = np.load(mean_path)
    std = np.load(std_path)
    tam = np.load(tam_path)
    sigma = np.load(sigma_path)
    # bin_edges_bytes = np.load(bytes_distributed_path)
    # bin_edges_flags = np.load(flags_distributed_path)
    bytes_reference_profile = np.load(bytes_reference_path)
    flags_reference_profile = np.load(flags_reference_path)

    # return cov, mean, std, tam, sigma, bin_edges_bytes, bin_edges_flags, bytes_reference_profile, flags_reference_profile
    return cov, mean, std, tam, sigma, bytes_reference_profile, flags_reference_profile

def detection_flows_tam(cov, mean, std, tam, sigma, df_flows):
    # print(df_flows)
    # calculation of Mahalanobis distance
    flows_np = df_flows.dropna().to_numpy()
    flows_np_normalized = (flows_np - mean) / std
    tam_flows_np_normalized = tam_lower(flows_np_normalized)
    diff = tam_flows_np_normalized - tam
    #temp = diff @ np.linalg.pinv(cov)
    temp = diff @ np.linalg.inv(cov)
    md = np.sum(temp * diff, axis = 1)
    md_sqrt = np.sqrt(md)

    # Detection algorithm
    # threshold = config.THRESHOLD_ALPHA * sigma  
    # pred = (md_sqrt > threshold).astype(int)
    # print("MD Square Root:")
    #print(md_sqrt)

    return md_sqrt

def renyi_divergence_pmf(p, q):
    """Compare matching histogram bins at alpha=0.5, returning nats."""
    outcomes = [(i,) for i in range(len(p))]
    with np.errstate(divide="ignore"):
        score = renyi_divergence(
            Distribution(outcomes, p), Distribution(outcomes, q), alpha=0.5
        ) * np.log(2)  # dit returns bits; preserve the existing threshold scale.
    return max(float(score), 0.0)


def detection_flows_info(
    df_flows, 
    bin_edges_bytes, 
    bin_edges_flags, 
    bytes_reference_profile, 
    flags_reference_profile
    ):

    # Information-theoretic analysis
    bytes_distributed = df_flows.iloc[:, 0].to_numpy()
    flags_distributed = df_flows.iloc[:, 1].to_numpy()

    # print(bytes_distributed, flags_distributed)
    divergence_score_np = np.zeros((bytes_distributed.shape[0],), dtype = "float32")

    for i in range(0, bytes_distributed.shape[0], 1):
        bytes_distributed_record = np.array(bytes_distributed[i])
        flags_distributed_record = np.array(flags_distributed[i])
        # print("Hi")
        #print(bytes_distributed_record, flags_distributed_record)

        bytes_hist_data, _ = np.histogram(bytes_distributed_record, bins = bin_edges_bytes)
        flags_hist_data, _ = np.histogram(flags_distributed_record, bins = bin_edges_flags)
        # print(bin_edges_bytes)

        p_bytes = bytes_hist_data / bytes_hist_data.sum()
        p_flags = flags_hist_data / flags_hist_data.sum()

        #print(p_bytes, p_flags)
        scores = np.zeros((bytes_reference_profile.shape[0], 2), dtype = "float32")

        for j in range(0, bytes_reference_profile.shape[0], 1):
            bytes_hist_ref = bytes_reference_profile[j, :]
            flags_hist_ref = flags_reference_profile[j, :]

            renyi_div_bytes = renyi_divergence_pmf(p_bytes, bytes_hist_ref)
            renyi_div_flags = renyi_divergence_pmf(p_flags, flags_hist_ref)

            scores[j, 0] = renyi_div_bytes
            scores[j, 1] = renyi_div_flags

            #print(renyi_div_bytes, renyi_div_flags)
        divergence_score = np.sum(np.min(scores, axis = 0))
        #print("This", divergence_score)
        divergence_score_np[i] = divergence_score

    # print("Divergence Score:")
    #print(divergence_score_np)
        #print(divergence_score)        

    return divergence_score_np

def detection_model(pred_stat, pred_info, threshold, method, window_size):
    # statistical analysis
    #print(pred_stat, pred_info)
    # print(pred_info)
    # threshold_positive = mean + config.THRESHOLD_ALPHA * sigma
    # threshold_negative = mean - config.THRESHOLD_ALPHA * sigma
    threshold_positive = threshold[1]
    threshold_negative = threshold[0]

    md_detection_binary = (
        (pred_stat < threshold_negative) |
        (pred_stat > threshold_positive)
    ).astype(int)
    
    info_detection_binary = (pred_info > config.THRESHOLD_DIVERGENCE[window_size]).astype(int)

    if method == "all":
        return {
            "combined": np.logical_or(md_detection_binary, info_detection_binary).astype(int),
            "mca": md_detection_binary,
            "divergence": info_detection_binary,
        }
    elif method == "combined":
        pred = np.logical_or(md_detection_binary, info_detection_binary).astype(int)
    elif method == "mca":
        pred = md_detection_binary
    elif method == "divergence":
        pred = info_detection_binary
    else:
        raise ValueError(f"Invalid method: {method}. Choose from 'combined', 'mca', 'divergence', or 'all'.")

    return pred

# def detection_model_combined(pred_stat, pred_info, sigma, mean, threshold, threshold_negative):
#     return 

# def detection_model_mca(pred_stat, pred_info, sigma, mean, threshold, threshold_negative):
#     return 0

# def detection_model_divergence(pred_stat, pred_info, sigma, mean, threshold, threshold_negative):
#     return 0


def accuracy(pred, true):
    report = classification_report(true, pred, output_dict = True)
    report = pd.DataFrame(report).transpose()
    report.to_csv(config.DETECTION_RATE_OUTPUT, index = True)
    print("\n--- Detection Rate ---")
    print(report)

    cm = confusion_matrix(true, pred)
    df_cm = pd.DataFrame(cm)
    df_cm.to_csv(config.DETECTION_CM_OUTPUT, index = True)

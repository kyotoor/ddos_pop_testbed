import config
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix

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

    cov = np.load(cov_path)
    mean = np.load(mean_path)
    std = np.load(std_path)
    tam = np.load(tam_path)
    sigma = np.load(sigma_path)

    return cov, mean, std, tam, sigma

def detection_flows(cov, mean, std, tam, sigma, df_flows):
    # calculation of Mahalanobis distance
    flows_np = df_flows.dropna().to_numpy()
    flows_np_normalized = (flows_np - mean) / std
    tam_flows_np_normalized = tam_lower(flows_np_normalized)
    diff = tam_flows_np_normalized - tam
    temp = diff @ np.linalg.pinv(cov)
    md = np.sum(temp * diff, axis = 1)
    md_sqrt = np.sqrt(md)

    # Detection algorithm
    threshold = config.THRESHOLD_ALPHA * sigma  
    pred = (md_sqrt > threshold).astype(int)
    print(pred)

    return pred

def accuracy(pred, true):
    report = classification_report(true, pred, output_dict = True)
    report = pd.DataFrame(report).transpose()
    report.to_csv(config.DETECTION_RATE_OUTPUT, index = True)
    print("\n--- Detection Rate ---")
    print(report)

    cm = confusion_matrix(true, pred)
    df_cm = pd.DataFrame(cm)
    df_cm.to_csv(config.DETECTION_CM_OUTPUT, index = True)
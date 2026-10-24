import numpy as np
import config

window_size = config.NETFLOW_WINDOW_LIST

for i in range(len(window_size)):
    md_normal = np.load(config.MAHALANOBIS_DIR + f"md_normal_{window_size[i]}.npy")

    lower = np.percentile(md_normal, 0)
    upper = np.percentile(md_normal, config.THRESHOLD_MCA)
    threshold = np.array([lower, upper])

    print(f"Window size: {window_size[i]}, Lower threshold: {lower}, Upper threshold: {upper}")

    np.save(config.DETECTION_MODEL_DIR + f"md_threshold_{window_size[i]}.npy", threshold)
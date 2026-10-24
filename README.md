# DDoS Attack Testbed at PoP of CDN [^1]
In this project, I created a DDoS attack mitigation testbed. It is a PoC (Proof of Concept) of my proposal at PoP (Point of Presence) of CDN (Content Delivery Network). See [blank](url) for the paper.

## Requirements and Setup for the Environment
You need to have uv [^2] and wget [^3] on your mitigation machine. You need to have native 3.x python to attack machines. And needed 16GB+ memory for build the detection models. Collected and trained data are [here](https://drive.google.com/drive/folders/1yK0BIgLc7snBU1WSgFt9niDzNlj1ktK2?usp=drive_link).

```bash
git clone https://github.com/kyotoor/ddos_pop_testbed.git
cd ddos_pop_testbed
uv venv --python "$(cat .python-version)"
uv sync --frozen
/bin/bash commands/command_setup.sh
```

## Benign Dataset Preparation
To make the anomaly-based detection algorithm, we need to collect the benign pcap files. We use MIWI dataset from WIDE project, Japan.

1. Get the data from MIWI Dataset https://mawi.wide.ad.jp/mawi/samplepoint-F/2024/202411191400.html
1. Get the label dataset form MIWILab dataset http://www.fukuda-lab.org/mawilab/v1.1/2024/11/19/20241119.html
1. Convert it to csv file 

```bash
/bin/bash commands/command_data.sh
```

## Preprocess for making detection model
```bash
uv run codes/packets_benign_filter.py
uv run codes/flows_collection_pcap.py
```

## Create the detection models
```bash
uv run codes/flows_detection_model_creation.py
uv run codes/md_detection_threshold.py
```

## Create the attack and prediction scheduler
```bash
uv run codes/scheduler_creation.py
```

## Experiment
Run follows on Windows detection system.
```bash
# Don't forget to set the private IP on WSL and native Windows
sudo nc -4 -lk 80 # On WSL of Windows
sudo nc -4 -ulk 80 # On WSL of Windows
```


### Evaluation
Prepare the attack and priority schedules from the Cloudflare data:

```bash
/bin/bash commands/command_evaluation.sh
uv run codes/visualization.py
```

The default `ATTACK_MODE=flow` uses the existing flow-oriented traffic. To use
SYN-only traffic with randomized source IP addresses and ports instead:

```bash
ATTACK_MODE=syn /bin/bash commands/command_evaluation.sh
```

Both modes use the same per-sender attack scheduler, shared start time, profile
interpolation, and burst/noise calculation. Each sender uses its own subnet from
`SYN_SOURCE_NETWORK_BY_IP` in `codes/config.py` (`198.18.1.0/24` through
`198.18.10.0/24` by default). SYN packets randomize the usable source address,
source port, and initial sequence number independently, without a handshake or
payload. Collectors and packet counters map these subnets back to the original
sender/AS, keeping the existing window schedules and evaluation paths.
The existing sending loop treats the interpolated rate as a packet budget per
iteration; it does not enforce an exact packets-per-second rate.

```bash
uv run codes/evaluation.py
```

This saves the queue threshold curve to `codes/queue_threshold_curve.png` and a
3-by-2 comparison of Small/Medium/Large Window Size, LSTM, XGBRanker, and the
proposal to `codes/queue_comparison.png`. The comparison uses the original CSVs
in `evaluation/<priority>/combined/results/queue/queue_count.csv`, with shared IP
colors and legend and threshold lines at 3000, 4000, and 4500 queued flows.

```bash
# Generate only the comparison; select another detection method with --method.
uv run codes/evaluation.py --plot comparison
# Choose an output path for the comparison.
uv run codes/evaluation.py --plot comparison --comparison-output evaluation/queue_comparison.png
```

Edit these settings at the top of `codes/evaluation.py` to adjust the comparison:

```python
QUEUE_Y_MAX = 5000
QUEUE_THRESHOLDS = (3000, 4000, 4500)  # Use () to hide the red lines.
```

The comparison also prints completed threshold excursions summed across all IPs
for each model and each threshold in `QUEUE_THRESHOLDS`. Consecutive samples
strictly above a threshold count as one excursion when the queue returns to or
below it. A segment already above the threshold at the start counts when it
returns; a segment still above it at the end is excluded. Simultaneous excursions
on different IPs count separately. Set `QUEUE_THRESHOLDS = ()` to disable both
the lines and the counts. Counts use all samples, including values above the
plot's Y-axis maximum.

Each run also prints Recall for all eight priorities (including `ideal` and
`order`) and all three methods (`combined`, `mca`, `divergence`), regardless of
`--method`, from all
`evaluation/<priority>/<method>/results/prediction/ip_*.txt` files. Each file
contains `total_flows detected_flows`, as written by `flows_mitigation.py`.
For the current attack-only experiments, Recall is the sum of detected flows
divided by the sum of total flows across all IPs (TP / (TP + FN)), rather than
an average of per-IP recalls. Missing prediction files or a total of zero are
reported as `N/A`. Mixed benign/attack experiments require ground-truth labels
to compute Recall; these summary files alone cannot provide it.

Each run also prints `ProcessingCPU` in microseconds per processed packet for
every priority and detection method. New mitigation runs write
`CPU_seconds packet_count` to `results/prediction/timing_ip_<IP>.txt`; the
evaluation script sums CPU seconds and packet counts across all IPs, then
calculates `1e6 * total_CPU_seconds / total_packets`. Existing evaluation runs
need to be rerun to collect timings; missing or incomplete timings and zero
packets are reported as `N/A`.

Timing covers feature preparation and detection inside each worker, excluding
model/threshold loading, pickle I/O, observation-window waits, and queue waits.
This measures average detection CPU cost, not packet latency or LSTM/XGB ranking
inference (the ranking outputs are precomputed). The current detector computes
both MCA and divergence scores for every method, so this metric measures the
existing processing pipeline rather than separately optimized detectors.

[^1]: Education and Research Purpose only. 
[^2]: https://docs.astral.sh/uv/
[^3]: https://man7.org/linux/man-pages/man1/wget.1.html

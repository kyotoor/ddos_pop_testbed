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

The default `ATTACK_MODE=flow` generates synthetic HTTP-shaped TCP traffic.
Each sender uses 100 fixed source ports (`40000`–`40099`) and emits one packet
per stream in round-robin order. Each stream repeats a 13-packet cycle: SYN,
ACK, ten complete HTTP/1.1 requests carried in PSH/ACK packets, and FIN/ACK.
Requests alternate GET and POST, starting with GET, and use `/test`,
`Host: <target IP>:<target port>`, and `Connection: keep-alive`.
Each POST body consists of `X` bytes with a length drawn uniformly from the
integers 128–1024. The random generator uses seed 43 combined with the source IP.

Scapy constructs these packets without receiving server responses or completing
TCP connections. This workload represents HTTP-shaped packet traffic for the
flow detector; it does not measure request completion or HTTP-server load.
The collector groups packets by five-tuple within each observation window, so
it can merge repeated 13-packet cycles into one record. Recall counts those
window-specific attack records, whose number changes with window size.

The optional SYN mode generates SYN-only traffic with randomized source IP
addresses and ports:

```bash
ATTACK_MODE=syn /bin/bash commands/command_evaluation.sh
```

In SYN mode, each sender uses its subnet from `SYN_SOURCE_NETWORK_BY_IP` in
`codes/config.py` (`198.18.1.0/24` through `198.18.10.0/24` by default). Each
packet independently randomizes its usable source address, source port, and
initial sequence number. Collectors and packet counters map these subnets back
to the original sender/AS.

Both modes use the same per-sender attack scheduler and shared start time.
The profile multiplied by `ATTACK_SCALE` defines the planned rate in packets
per second, including TCP control packets. The sender linearly interpolates
the profile at the midpoint of each 50 ms slot, multiplies by the slot duration,
and carries fractional packet budgets between slots. The profile alone determines
this planned rate. Zero-rate periods send no packets, and each run lasts the
configured duration. Packets are sent in batches of at most 100 using a monotonic
clock. Expired work is skipped; Scapy batch transmission can still overrun a slot.

Each sender logs a workload trace ID, planned, sent, and expired packet counts,
and the number of batches that overran a slot. The launcher saves its output to
`results/attack/<timestamp>/ip_<IP>.log`. Compare trace IDs for the same source IP
and actual sent/captured counts across runs before attributing differences to
window size. This simplified generator is workload version 4. Its payloads and
packet schedule differ from earlier versions, so rerun all compared methods
with this version to obtain comparable results. The generator does not target
a particular Recall value.

Results are saved under `evaluation/` by default. Set `EVALUATION_ROOT` to choose
another directory, and pass that directory to `codes/evaluation.py` with
`--evaluation-dir` when generating the report.

Start each comparison with an empty `output/flows` directory and keep the same
attack schedule, scale, and source configuration for every window size. Leftover
batches are otherwise included in the next run. The measured queue counts saved
flow records, including records being processed; a Small > Medium > Large queue
ordering is a hypothesis to test, rather than a property enforced by the sender.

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

Missing queue CSVs in the archive are skipped. If none are available for a plot,
that plot is not generated and Recall reporting still runs (`N/A` when prediction files are
also missing). `commands/command_evaluation.sh` archives results under
`evaluation/` after each experiment finishes. To plot the current run's queue CSV directly:

```bash
uv run codes/evaluation.py results/queue/queue_count.csv --plot threshold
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

[^1]: Education and Research Purpose only. 
[^2]: https://docs.astral.sh/uv/
[^3]: https://man7.org/linux/man-pages/man1/wget.1.html

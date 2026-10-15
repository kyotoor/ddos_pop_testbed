# DDoS Attack Testbed at PoP of CDN [^1]
In this project, I created a DDoS attack mitigation testbed. It is a PoC (Proof of Concept) of my proposal at PoP (Point of Presence) of CDN (Content Delivery Network). See [blank](url) for the paper.

## Requirements and Setup for the Environment
You need to have uv [^2] and wget [^3] on your mitigation machine. You need to have native 3.x python to attack machines. And needed 16GB+ memory for build the detection models.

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
```

## Create the attack and prediction scheduler
```bash
uv run codes/scheduler_creation.py
```

## Experiment
`command_schedule.sh` copies each IP's attack pkl and `config.py` to `/tmp`
on the sender. `attack.py` reads its pkl there and uses `ATTACK_SCALE` to scale
the batch size, rather than setting an exact packet rate.

`scheduler_creation.py` also saves `output/priority_scheduler/window_schedule.pkl`
as `{IP: [window sizes]}`, using XGBRanker priorities (rank 0 gets the shortest
window). `command_main.sh` gives attack, collection, mitigation, and packet
counting a shared start time. Collection switches windows every `INTERVAL`
seconds without restarting the sniffer. Mitigation uses the model matching
each saved batch's `window_<size>` directory, including older queued batches.

The default `INTERVAL = 15 * 60` gives 48 intervals over 12 hours. The 49th
schedule point is the endpoint. For a shorter experiment, change `INTERVAL`
in `codes/config.py`; all four processes use the same interval and duration.
The queue counter remains active until collection and mitigation finish.

```bash
sudo nc -4 -lk 80 # On WSL of Windows
sudo nc -4 -ulk 80 # On WSL of Windows ネットワークインターフェースに気をつける．
/bin/bash commands/command_main.sh
```
Dont forget to set the private IP

# ここでどうやってアップデートさせるかかあ．まあがんばるかあ．

### Evaluation
Prepare the attack and priority schedules from the Cloudflare data:

```bash
uv run codes/scheduler_creation.py
```

Configure `ASN_LIST`, `PRIVATE_IP_LIST`, `ATTACK_START_INDEX`, and `ATTACK_LENGTH`
in `codes/config.py`. Each `output/attack_scheduler/ip_<IP>_attack_scheduler.pkl`
contains `timestamps` and `values`. With `ATTACK_LENGTH = 48`, each list has
49 samples spanning 12 hours at 15-minute intervals. Re-running replaces the
corresponding schedule files.

After collection finishes, each IP's collected flow counts are saved as pickle
in `results/amount_flows/ip_<IP>/time_<timestamp>_amount_flows.pkl`.

Run `/bin/bash commands/command_queue.sh` alongside collection and mitigation to
record the number of flows remaining on disk in `results/queue/queue_count.csv`.
Each row contains `timestamp` and the total flow count for each IP, sampled at
`RECORD_INTERVAL` from `commands/config.sh`. The counter sums the number of flow
entries in `output/flows/ip_<IP>/window_*/*.pkl`, excluding temporary files.
This includes batches still being processed and excludes batches waiting to be
saved in memory. Flows present in separate batches are counted separately.
The scan is sequential, so each row is an approximate snapshot. Stop the counter
with Ctrl+C when running it directly. Each run overwrites the previous CSV.

```bash
uv run codes/visualization.py
```

[^1]: Education and Research Purpose only. 
[^2]: https://docs.astral.sh/uv/
[^3]: https://man7.org/linux/man-pages/man1/wget.1.html

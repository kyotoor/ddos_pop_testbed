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

## Experiment
```bash
sudo nc -4 -lk 80 # On WSL of Windows
sudo nc -4 -ulk 80 # On WSL of Windows ネットワークインターフェースに気をつける．
/bin/bash commands/command_main.sh
```
# ここでどうやってアップデートさせるかかあ．まあがんばるかあ．

### Evaluation
```bash
uv run codes/visualization.py
```

[^1]: Education and Research Purpose only. 
[^2]: https://docs.astral.sh/uv/
[^3]: https://man7.org/linux/man-pages/man1/wget.1.html

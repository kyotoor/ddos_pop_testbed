# DDoS attack testbed at PoP of CDN
In this project, I will create DDoS attack and mitigation testbed. PoC (Proof of Concept) of my proposal reagarding mitigaion at PoP of CDN.

## System RUN
```bash
uv run main.py
```

## Program Configuration
```bash
# Start the benign traffic
bash command_normal.sh
# Start collectiong benign traffic 
uv run data_collection.py
```
1. Get the python script from MIWILab http://www.fukuda-lab.org/mawilab/documentation.html#labels
1. Get the label dataset form MIWILab dataset http://www.fukuda-lab.org/mawilab/v1.1/2024/11/19/20241119.html
1. Get the data from MIWI Dataset https://mawi.wide.ad.jp/mawi/samplepoint-F/2024/202412011400.html
1. Convert it to csv file 

```bash
cd data
wget https://mawi.wide.ad.jp/mawi/samplepoint-F/2024/202411191400.pcap.gz
wget http://www.fukuda-lab.org/mawilab/v1.1/2024/11/19/20241119_anomalous_suspicious.csv
wget http://www.fukuda-lab.org/mawilab/v1.1/2024/11/19/20241119_notice.csv
gunzip 202411191400.pcap.gzgunzip 
rm 202411191400.pcap.gz
```









# Building the detection model
uv run netflow_detection_model_creation.py
uv run packet_detection_model_creation.py

# Start the attack traffic
bash command_attack.sh

# Building the adoption model to update the model
uv run as_priority.py
```



## Traffic Generation
It is always hard to imitate the real-world traffic.

### Attack traffic generation
Attack traffic is imitated following cloudfalre 
pre-scaled

### Normal traffic generation

## Network Configutation and Setup

## Detection Model Build

## Proposal Model Build

## Connection of the Model 

### Machine Confiiguration
Install Raspberry Pi OS

163.221.52.125

163.221.52.166
163.221.52.132
163.221.52.181
163.221.52.140
163.221.52.184
163.221.52.145
163.221.52.146
163.221.52.141


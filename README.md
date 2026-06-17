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


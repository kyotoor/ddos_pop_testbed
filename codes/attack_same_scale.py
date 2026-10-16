from scapy.all import *
import argparse
import json
import random
import subprocess
import time
import math

random.seed(43)

TARGET_IP = "192.168.100.111"
TARGET_PORT = 80
INTERVAL = 50
TOTAL_DURATION = 50
STEP = 0.05

parser = argparse.ArgumentParser()
parser.add_argument("--source-ip", help="Local IPv4 address to send from")
args = parser.parse_args()

if args.source_ip:
    interfaces = json.loads(
        subprocess.check_output(["ip", "-j", "-4", "addr", "show"], text=True)
    )
    local_ips = {
        address["local"]
        for interface in interfaces
        for address in interface.get("addr_info", [])
    }
    if args.source_ip not in local_ips:
        parser.error(f"--source-ip {args.source_ip} is not assigned to this machine")

source_ip = args.source_ip or conf.route.route(TARGET_IP)[1]
print(f"Sending from {source_ip} to {TARGET_IP}:{TARGET_PORT}", flush=True)

profile = [
    100,
    300,
    800,
    2000,
    1000,
    500,
]

start_time = time.monotonic()
total_steps = int(TOTAL_DURATION / STEP)

for step in range(total_steps):

    # Fixed simulation time
    elapsed = step * STEP

    idx = int(elapsed // INTERVAL) % len(profile)
    next_idx = (idx + 1) % len(profile)

    progress = (elapsed % INTERVAL) / INTERVAL

    base_rate = (
        profile[idx] * (1 - progress)
        + profile[next_idx] * progress
    )

    micro_wave = 0.2 * math.sin(2 * math.pi * elapsed / 5)
    noise = random.uniform(-0.15, 0.15)

    rate = base_rate * (1 + micro_wave + noise)

    if random.random() < 0.03:
        rate *= random.uniform(2, 5)

    rate = max(1, int(rate))

    pkt = (
        IP(src=source_ip, dst=TARGET_IP)
        / TCP(
            sport=RandShort(),
            dport=TARGET_PORT,
            flags="S"
        )
    )

    send(pkt, count=rate, verbose=False)

    # Maintain scheduled interval
    next_time = start_time + (step + 1) * STEP
    sleep_time = next_time - time.monotonic()

    if sleep_time > 0:
        time.sleep(sleep_time)
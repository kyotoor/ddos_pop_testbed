from scapy.all import IP, TCP, conf, send
import argparse
import json
import random
import subprocess
import time
import math
import config

TARGET_IP = config.TARGET_IP
TARGET_PORT = config.TARGET_PORT
INTERVAL = config.INTERVAL
TOTAL_DURATION = config.TOTAL_DURATION
STEP = 0.05
SEED = 43

# Use the same profile on every host, rather than the per-IP scheduler files.
PROFILE = [
    100,
    300,
    800,
    2000,
    1000,
    500,
]

def rate_for_step(step):
    # A step's randomness does not depend on host speed or Scapy's random fields.
    rng = random.Random(SEED + 2 * step)
    elapsed = step * STEP

    idx = int(elapsed // INTERVAL) % len(PROFILE)
    next_idx = (idx + 1) % len(PROFILE)

    progress = (elapsed % INTERVAL) / INTERVAL

    base_rate = (
        PROFILE[idx] * (1 - progress)
        + PROFILE[next_idx] * progress
    )

    micro_wave = 0.2 * math.sin(2 * math.pi * elapsed / 5)
    noise = rng.uniform(-0.15, 0.15)

    rate = base_rate * (1 + micro_wave + noise)

    if rng.random() < 0.03:
        rate *= rng.uniform(2, 5)

    return max(1, int(rate))


def packets_for_step(source_ip, step, count):
    rng = random.Random(SEED + 2 * step + 1)
    for _ in range(count):
        yield (
            IP(src=source_ip, dst=TARGET_IP)
            / TCP(sport=rng.randrange(65536), dport=TARGET_PORT, flags="S")
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-ip", help="Local IPv4 address to send from")
    parser.add_argument("--start-time", type=float, help="Shared experiment start (Unix timestamp)")
    args = parser.parse_args()
    if args.start_time is not None and not math.isfinite(args.start_time):
        parser.error("--start-time must be finite")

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

    start_epoch = args.start_time if args.start_time is not None else time.time()
    start_clock = time.monotonic() + start_epoch - time.time()
    end_clock = start_clock + TOTAL_DURATION
    for step in range(math.ceil(TOTAL_DURATION / STEP)):
        scheduled = start_clock + step * STEP
        time.sleep(max(0.0, scheduled - time.monotonic()))
        now = time.monotonic()
        if now >= end_clock:
            break
        # Skip expired slots instead of sending a catch-up burst after a delay.
        if now >= scheduled + STEP:
            continue
        send(packets_for_step(source_ip, step, rate_for_step(step)), verbose=False)


if __name__ == "__main__":
    main()

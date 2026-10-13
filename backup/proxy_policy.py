import ipaddress
import json
import os
import time
from pathlib import Path

import config


def policy_path(client_ip):
    normalized_ip = str(ipaddress.ip_address(client_ip))
    return Path(config.PROXY_POLICY_DIR) / f"ip_{normalized_ip}.json"


def load_policy(client_ip):
    path = policy_path(client_ip)
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return None


def publish_policy(
    client_ip,
    run_started_at,
    observed_until,
    blocked,
    window_size,
    flow_count,
    blocked_flows,
    ttl,
):
    path = policy_path(client_ip)
    path.parent.mkdir(parents=True, exist_ok=True)

    current = load_policy(client_ip)
    if current is not None:
        current_run = float(current.get("run_started_at", 0.0))
        current_observation = float(current.get("observed_until", 0.0))
        if current_run > run_started_at:
            return False
        if current_run == run_started_at and current_observation > observed_until:
            return False

    decided_at = time.time()
    policy = {
        "client_ip": client_ip,
        "run_started_at": float(run_started_at),
        "observed_until": float(observed_until),
        "decided_at": decided_at,
        "expires_at": float(observed_until) + float(ttl),
        "blocked": bool(blocked),
        "window_size": window_size,
        "flow_count": int(flow_count),
        "blocked_flow_count": len(blocked_flows),
        "blocked_flows": blocked_flows,
    }

    temporary_path = path.with_suffix(".json.tmp")
    with temporary_path.open("w", encoding="utf-8") as file:
        json.dump(policy, file, ensure_ascii=False)
    os.replace(temporary_path, path)
    return True


def reset_policy(client_ip, run_started_at, ttl):
    return publish_policy(
        client_ip=client_ip,
        run_started_at=run_started_at,
        observed_until=run_started_at,
        blocked=False,
        window_size=None,
        flow_count=0,
        blocked_flows=[],
        ttl=ttl,
    )

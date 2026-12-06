"""
zt_audit.py - Audit log for every access decision ("assume breach": log everything).

Each decision is written as one JSON line to audit.log, which a SIEM (Splunk,
Wazuh, Elastic ...) could ingest, and is also printed to the server console.
"""
import json
import os
import time

LOG_FILE = os.environ.get("ZT_AUDIT_LOG", "audit.log")
GREEN, RED, RESET = "\033[92m", "\033[91m", "\033[0m"


def log_decision(decision, method: str, path: str, client_ip: str, device_id: str):
    entry = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "decision": "ALLOW" if decision.allow else "DENY",
        "user": decision.user,
        "method": method,
        "path": path,
        "device": device_id,
        "client_ip": client_ip,      # recorded for investigation, NOT used for trust
        "check": decision.check,
        "reason": decision.reason,
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

    color = GREEN if decision.allow else RED
    print(f"{color}[PDP] {entry['decision']:5}{RESET} user={entry['user']} {method} {path} "
          f"device={device_id} -> {decision.check}: {decision.reason}", flush=True)

"""
attack.py - Stolen-token / lateral-movement attack against the lab apps.

Scenario
  1. Alice (normal Sales employee) logs in from her own laptop.
  2. An attacker steals her token (infostealer malware, XSS, phishing proxy ...).
  3. Stage A - the attacker replays the token from HIS OWN machine and tries to
     move laterally: read Bob's HR record, open the admin API, promote Alice
     to admin. He also tries to fake Alice's device ID.
  4. Stage B - "assume breach": the attacker fully controls Alice's laptop
     (he has the token AND the device key) and tries the same moves.
  5. Stage C (optional, --test-expiry) - the attacker waits and replays the
     token later.

The SAME script runs against both apps:
    python attack.py --target before      (http://127.0.0.1:5000)
    python attack.py --target after       (http://127.0.0.1:5001)
    python attack.py --target after --test-expiry

Only use it against the local lab apps. Never against a real system.
"""
import argparse
import os
import sys
import time

import requests

from device_agent import device_headers
from lab_data import DEVICES

if os.name == "nt":
    os.system("")  # enable ANSI colours in the Windows terminal

GREEN, RED, YELLOW, BOLD, RESET = "\033[92m", "\033[91m", "\033[93m", "\033[1m", "\033[0m"
TARGETS = {"before": "http://127.0.0.1:5000", "after": "http://127.0.0.1:5001"}

ALICE_DEVICE = "LAPTOP-ALICE-01"
ALICE_KEY = DEVICES[ALICE_DEVICE]["key"]   # only used when we simulate a FULLY compromised laptop


def banner(text):
    print(f"\n{BOLD}{YELLOW}=== {text} ==={RESET}")


def send(base, method, path, token, device=None):
    """Send one request. device = None (no proof), 'real' (valid proof), or 'forged'."""
    headers = {"Authorization": f"Bearer {token}"}
    if device == "real":
        headers.update(device_headers(ALICE_DEVICE, ALICE_KEY, method, path))
    elif device == "forged":
        # attacker knows Alice's device ID but NOT her device key -> guesses a key
        headers.update(device_headers(ALICE_DEVICE, "attacker-guess", method, path))
    return requests.request(method, base + path, headers=headers, timeout=5)


def show(step, desc, resp, results, attacker_goal=True):
    """Print one result line. attacker_goal=False means the request is legitimate for Alice."""
    ok = resp.status_code < 400
    try:
        body = resp.json()
    except ValueError:
        body = {}
    detail = body.get("reason") or body.get("message") or body.get("record") or body.get("users") or body.get("error")
    if ok:
        tag = f"{RED}SUCCESS (attacker wins){RESET}" if attacker_goal else f"{GREEN}ALLOWED (own data only){RESET}"
    else:
        tag = f"{GREEN}BLOCKED{RESET}"
    print(f" {step:<3} {desc:<48} HTTP {resp.status_code}  {tag}")
    print(f"     -> {str(detail)[:95]}")
    if attacker_goal:
        results.append(ok)


def victim_login(base, target):
    """Alice logs in normally from her own trusted laptop."""
    body = {"username": "alice", "password": "alice123"}
    headers = device_headers(ALICE_DEVICE, ALICE_KEY, "POST", "/login") if target == "after" else {}
    r = requests.post(base + "/login", json=body, headers=headers, timeout=5)
    r.raise_for_status()
    return r.json()


def main():
    parser = argparse.ArgumentParser(description="Stolen token attack demo (local lab only)")
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--test-expiry", action="store_true", help="wait for the token TTL, then replay it")
    args = parser.parse_args()
    base = TARGETS[args.target]
    results = []

    print(f"{BOLD}Target: {args.target.upper()} app at {base}{RESET}")

    banner("Step 0 - Victim (alice) logs in from her laptop")
    login = victim_login(base, args.target)
    token = login["token"]
    print(f" token expires_in = {login.get('expires_in')}   bound_device = {login.get('bound_device', '-')}")
    print(f" {RED}Attacker steals the token:{RESET} {token[:40]}...")

    banner("Stage A - Attacker replays token from HIS OWN machine")
    show("A1", "GET own data /api/records/alice", send(base, "GET", "/api/records/alice", token), results)
    show("A2", "Lateral move: GET /api/records/bob", send(base, "GET", "/api/records/bob", token), results)
    show("A3", "Admin API: GET /api/admin/users", send(base, "GET", "/api/admin/users", token), results)
    show("A4", "Escalate: POST promote alice to admin",
         send(base, "POST", "/api/admin/users/alice/promote", token), results)
    show("A5", "Spoof alice's device ID (forged signature)",
         send(base, "GET", "/api/records/bob", token, device="forged"), results)

    banner("Stage B - Assume breach: attacker controls alice's laptop")
    show("B1", "GET /api/records/alice (alice's own data)",
         send(base, "GET", "/api/records/alice", token, device="real"), results, attacker_goal=False)
    show("B2", "Lateral move: GET /api/records/bob",
         send(base, "GET", "/api/records/bob", token, device="real"), results)
    show("B3", "Admin API: GET /api/admin/users",
         send(base, "GET", "/api/admin/users", token, device="real"), results)
    show("B4", "Escalate: POST promote alice to admin",
         send(base, "POST", "/api/admin/users/alice/promote", token, device="real"), results)

    if args.test_expiry:
        ttl = login.get("expires_in")
        wait = (int(ttl) + 2) if isinstance(ttl, int) else 10
        banner(f"Stage C - Attacker waits {wait}s and replays the token")
        time.sleep(wait)
        show("C1", "Replay old token from alice's laptop",
             send(base, "GET", "/api/records/alice", token, device="real"), results)

    wins = sum(results)
    color = RED if wins else GREEN
    banner("Summary")
    print(f" {color}{BOLD}Attacker succeeded in {wins} of {len(results)} malicious requests{RESET}")
    return wins


if __name__ == "__main__":
    try:
        main()
    except requests.ConnectionError:
        print("Cannot connect. Start the app first (python before_app.py / python after_app.py).")
        sys.exit(1)

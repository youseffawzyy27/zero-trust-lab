"""
legit_users.py - Check that Zero Trust does not break normal work.

A good defense blocks the attacker but still lets real users do their job:
  * alice on her compliant laptop reads her own record   -> ALLOW
  * carol (admin) on her compliant laptop lists users     -> ALLOW
  * bob's laptop is missing updates (non-compliant)       -> DENY at login
  * alice logs out, then reuses the same token            -> DENY (revoked)

Run against the Zero Trust app:   python legit_users.py
"""
import os

import requests

from device_agent import device_headers
from lab_data import DEVICES, USERS

if os.name == "nt":
    os.system("")

BASE = "http://127.0.0.1:5001"
GREEN, RED, RESET = "\033[92m", "\033[91m", "\033[0m"


def signed(method, path, user, device_id, token=None, json=None):
    headers = device_headers(device_id, DEVICES[device_id]["key"], method, path)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return requests.request(method, BASE + path, headers=headers, json=json, timeout=5)


def login(user, device_id):
    return signed("POST", "/login", user, device_id, json={"username": user, "password": USERS[user]["password"]})


def report(label, resp, expect_allow):
    allowed = resp.status_code < 400
    good = allowed == expect_allow
    mark = f"{GREEN}OK{RESET}" if good else f"{RED}UNEXPECTED{RESET}"
    body = resp.json()
    detail = body.get("reason") or body.get("record") or body.get("users") or body.get("message")
    print(f" [{mark}] {label:<45} HTTP {resp.status_code}  {'ALLOW' if allowed else 'DENY'}")
    print(f"        -> {str(detail)[:95]}")


if __name__ == "__main__":
    print("Legitimate users on the ZERO TRUST app\n")

    t_alice = login("alice", "LAPTOP-ALICE-01").json()["token"]
    report("alice reads her own record", signed("GET", "/api/records/alice", "alice", "LAPTOP-ALICE-01", t_alice), True)

    t_carol = login("carol", "LAPTOP-CAROL-01").json()["token"]
    report("carol (admin) lists users", signed("GET", "/api/admin/users", "carol", "LAPTOP-CAROL-01", t_carol), True)

    report("bob logs in from non-compliant laptop", login("bob", "LAPTOP-BOB-01"), False)

    signed("POST", "/logout", "alice", "LAPTOP-ALICE-01", t_alice)
    report("alice reuses token after logout",
           signed("GET", "/api/records/alice", "alice", "LAPTOP-ALICE-01", t_alice), False)

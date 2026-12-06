# Zero Trust Lab – Web Security (CCY4104) Project

A small Python/Flask lab that shows **Zero Trust** ("never trust, always verify") stopping a
**stolen-token / lateral-movement attack**.

| App | Port | Security model |
|-----|------|----------------|
| `before_app.py` | 5000 | Perimeter trust: one login = long-lived token = access to everything |
| `after_app.py`  | 5001 | Zero Trust: every request checked for identity, device and least privilege, and logged |

The same attack script (`attack.py`) runs against both apps.
Result: **8 / 8** malicious requests succeed on the BEFORE app, **0 / 9** on the AFTER app.

> ⚠️ For learning only. `before_app.py` is vulnerable on purpose. Run everything on your own
> machine (127.0.0.1). Never point `attack.py` at a real system.

## Requirements
- Python 3.10 or newer
- `pip install -r requirements.txt` (Flask, PyJWT, requests, pytest)

## Quick start (one command)
```bash
git clone https://github.com/youseffawzyy27/zero-trust-lab.git
cd zero-trust-lab
python -m venv venv
# Windows: venv\Scripts\activate     Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
python run_demo.py
```
`run_demo.py` starts both apps, runs the attack on each one, runs the legitimate-user checks, then stops the apps.

## Step by step (for the live demo)
Use three terminals in the project folder.

```bash
# Terminal 1 - vulnerable app
python before_app.py

# Terminal 2 - Zero Trust app (8-second tokens so expiry is quick to show)
#   Windows (cmd):        set ZT_TOKEN_TTL=8 && python after_app.py
#   Windows (PowerShell): $env:ZT_TOKEN_TTL=8; python after_app.py
#   Linux/macOS:          ZT_TOKEN_TTL=8 python after_app.py

# Terminal 3 - the attacker
python attack.py --target before
python attack.py --target after --test-expiry
python legit_users.py           # normal users still work on the Zero Trust app
```
Terminal 2 prints every ALLOW / DENY decision live. The same decisions are saved in `audit.log` (JSON lines).

Run the automated tests:
```bash
python -m pytest -v
```

## Files
| File | What it does |
|------|--------------|
| `lab_data.py` | Fake users, roles, HR records and the device inventory |
| `before_app.py` | Perimeter-trust app (the vulnerable "before") |
| `after_app.py` | Zero Trust app: login with device check, short-lived JWT, **PEP** in `before_request` |
| `zt_policy.py` | **PDP** – identity, device and least-privilege checks, default deny |
| `zt_audit.py` | Logs every decision to `audit.log` and the console |
| `device_agent.py` | Simulates a trusted device: signs each request with its secret key (stands in for mTLS / TPM) |
| `attack.py` | Stolen-token attack: replay, lateral movement, admin API, privilege escalation, device spoofing, expiry |
| `legit_users.py` | Shows real users are not blocked (and a non-compliant laptop is) |
| `run_demo.py` | Runs the whole demo with one command |
| `test_lab.py` | pytest tests for both apps |

## Lab accounts
| User | Password | Role | Device | Device status |
|------|----------|------|--------|---------------|
| alice | alice123 | employee | LAPTOP-ALICE-01 | compliant |
| bob | bob123 | employee | LAPTOP-BOB-01 | **non-compliant** (missing updates) |
| carol | carol123 | admin | LAPTOP-CAROL-01 | compliant |

## How the Zero Trust check works
For every `/api/*` request the PEP asks the PDP, which checks in order (first failure = DENY):
1. **Identity** – valid JWT signature, not expired (short TTL), not revoked, user still exists.
2. **Device** – device ID, timestamp and HMAC signature present and valid; device registered to this user and compliant; token bound to this device.
3. **Least privilege** – an explicit policy rule allows this role to do this action on this resource. No rule = deny.

The client IP is logged but **never** used to grant trust.

## Troubleshooting
- **`run_demo.py` waits about a minute at Stage C:** the apps from the step-by-step demo are still running (with the default 60-second token). Close those terminals (Ctrl+C) before running `run_demo.py`.
- **"Cannot connect":** start the app first (`python before_app.py` / `python after_app.py`).
- **`python` is not recognized (Windows):** use `py` instead, e.g. `py run_demo.py`.

## Notes / limits
- The device proof is an HMAC with a shared key. Real systems use client certificates (mTLS) or hardware-backed keys (TPM).
- Data is in memory and resets when an app restarts.
- On macOS port 5000 may be used by AirPlay: set `BEFORE_PORT=5050` and change `TARGETS` in `attack.py`.

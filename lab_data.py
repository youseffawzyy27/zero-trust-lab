"""
lab_data.py - Fake data shared by both apps (users, devices, HR records).

Everything lives in memory and is made up. Passwords are stored in plain text
ONLY because this is a throwaway local lab. A real app must store salted hashes
(bcrypt / argon2) and never plain passwords.
"""
import copy

# ---------------------------------------------------------------------------
# Identity store (who the users are and what role they hold)
# ---------------------------------------------------------------------------
USERS = {
    "alice": {"password": "alice123", "role": "employee", "dept": "Sales",   "email": "alice@corp.local"},
    "bob":   {"password": "bob123",   "role": "employee", "dept": "Finance", "email": "bob@corp.local"},
    "carol": {"password": "carol123", "role": "admin",    "dept": "IT",      "email": "carol@corp.local"},
}

# ---------------------------------------------------------------------------
# Sensitive HR records - each employee should only see their OWN record
# ---------------------------------------------------------------------------
RECORDS = {
    "alice": {"salary_egp": 18000, "leave_days": 12, "bank_iban": "EG00-FAKE-0001"},
    "bob":   {"salary_egp": 25000, "leave_days": 7,  "bank_iban": "EG00-FAKE-0002"},
    "carol": {"salary_egp": 32000, "leave_days": 15, "bank_iban": "EG00-FAKE-0003"},
}

# ---------------------------------------------------------------------------
# Device inventory (used ONLY by the Zero Trust app)
#   key        -> secret that lives on the device (simulates a TPM / client
#                 certificate private key). The server uses it to verify that a
#                 request really comes from this device.
#   compliant  -> device posture (patched OS, disk encryption, EDR running ...)
# ---------------------------------------------------------------------------
DEVICES = {
    "LAPTOP-ALICE-01": {"owner": "alice", "key": "k-alice-7f3a9c", "compliant": True,  "os": "Windows 11 (patched)"},
    "LAPTOP-BOB-01":   {"owner": "bob",   "key": "k-bob-21be04",   "compliant": False, "os": "Windows 10 (missing updates)"},
    "LAPTOP-CAROL-01": {"owner": "carol", "key": "k-carol-c0ffee", "compliant": True,  "os": "Ubuntu 24.04 (patched)"},
}


def fresh_users():
    """Return a private copy so each app can change roles without affecting the other."""
    return copy.deepcopy(USERS)


def fresh_records():
    return copy.deepcopy(RECORDS)


def fresh_devices():
    return copy.deepcopy(DEVICES)

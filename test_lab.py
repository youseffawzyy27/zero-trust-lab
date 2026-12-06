"""
test_lab.py - Automated tests (pytest). Uses Flask's test client, so no server needs to run.

    python -m pytest -v
"""
import os

os.environ["ZT_AUDIT_LOG"] = "test_audit.log"

import after_app      # noqa: E402
import before_app     # noqa: E402
from device_agent import device_headers   # noqa: E402
from lab_data import DEVICES              # noqa: E402

ALICE_DEV = "LAPTOP-ALICE-01"


def dev(method, path, device=ALICE_DEV, key=None):
    return device_headers(device, key or DEVICES[device]["key"], method, path)


# ------------------------------------------------------------------ BEFORE app
def test_before_stolen_token_reaches_everything():
    c = before_app.app.test_client()
    token = c.post("/login", json={"username": "alice", "password": "alice123"}).json["token"]
    h = {"Authorization": f"Bearer {token}"}
    assert c.get("/api/records/bob", headers=h).status_code == 200      # lateral movement works
    assert c.get("/api/admin/users", headers=h).status_code == 200      # admin API open


# ------------------------------------------------------------------- AFTER app
def zt_login(c, user="alice", password="alice123", device=ALICE_DEV):
    return c.post("/login", json={"username": user, "password": password}, headers=dev("POST", "/login", device))


def test_after_owner_allowed():
    c = after_app.app.test_client()
    token = zt_login(c).json["token"]
    h = {"Authorization": f"Bearer {token}", **dev("GET", "/api/records/alice")}
    assert c.get("/api/records/alice", headers=h).status_code == 200


def test_after_token_without_device_proof_denied():
    c = after_app.app.test_client()
    token = zt_login(c).json["token"]
    r = c.get("/api/records/alice", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403 and r.json["check"] == "device"


def test_after_forged_device_signature_denied():
    c = after_app.app.test_client()
    token = zt_login(c).json["token"]
    h = {"Authorization": f"Bearer {token}", **dev("GET", "/api/records/alice", key="wrong-key")}
    assert c.get("/api/records/alice", headers=h).status_code == 403


def test_after_lateral_movement_and_admin_denied():
    c = after_app.app.test_client()
    token = zt_login(c).json["token"]
    for method, path in [("GET", "/api/records/bob"), ("GET", "/api/admin/users"),
                         ("POST", "/api/admin/users/alice/promote")]:
        h = {"Authorization": f"Bearer {token}", **dev(method, path)}
        r = c.open(path, method=method, headers=h)
        assert r.status_code == 403 and r.json["check"] == "privilege"


def test_after_noncompliant_device_cannot_login():
    c = after_app.app.test_client()
    r = zt_login(c, "bob", "bob123", "LAPTOP-BOB-01")
    assert r.status_code == 403


def test_after_revoked_token_denied():
    c = after_app.app.test_client()
    token = zt_login(c).json["token"]
    c.post("/logout", headers={"Authorization": f"Bearer {token}"})
    h = {"Authorization": f"Bearer {token}", **dev("GET", "/api/records/alice")}
    assert c.get("/api/records/alice", headers=h).status_code == 401

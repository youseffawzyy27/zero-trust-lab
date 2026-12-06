"""
after_app.py - AFTER: the same app protected by Zero Trust.

"Never trust, always verify." Changes compared with before_app.py:
  * login needs password AND a registered, compliant device
  * login returns a SHORT-LIVED signed JWT that is bound to that device
  * a Policy Enforcement Point (PEP) runs before EVERY /api request and asks
    the Policy Decision Point (PDP, zt_policy.py) for ALLOW / DENY
  * least privilege: admin API for admins only; records only for their owner
  * every decision (allow and deny) is written to audit.log
  * logout revokes the token immediately

Run:  python after_app.py           (listens on http://127.0.0.1:5001)
      set ZT_TOKEN_TTL=8 to make tokens expire after 8 seconds for the demo
"""
import os
import secrets
import time
import uuid

import jwt
from flask import Flask, g, jsonify, request

import lab_data
import zt_audit
from zt_policy import Decision, PolicyDecisionPoint

app = Flask(__name__)

SECRET = os.environ.get("ZT_SECRET") or secrets.token_hex(32)   # signing key for JWTs
TOKEN_TTL = int(os.environ.get("ZT_TOKEN_TTL", "60"))          # seconds (short-lived)

USERS = lab_data.fresh_users()
RECORDS = lab_data.fresh_records()
DEVICES = lab_data.fresh_devices()
REVOKED = set()

pdp = PolicyDecisionPoint(SECRET, USERS, DEVICES, REVOKED)


# ---------------------------------------------------------------------------
# Login: verify identity AND device before issuing a token
# ---------------------------------------------------------------------------
@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify(decision="DENY", reason="bad credentials"), 401

    # The device must prove itself even at login time
    problem = pdp.verify_device(username, "POST", "/login", request.headers)
    if problem:
        zt_audit.log_decision(Decision(False, "device", problem, username),
                              "POST", "/login", request.remote_addr, request.headers.get("X-Device-ID"))
        return jsonify(decision="DENY", check="device", reason=problem), 403

    now = int(time.time())
    claims = {
        "sub": username,
        "dev": request.headers["X-Device-ID"],  # token is bound to this device
        "jti": uuid.uuid4().hex,                # unique ID so it can be revoked
        "iat": now,
        "exp": now + TOKEN_TTL,                 # short lifetime
    }
    token = jwt.encode(claims, SECRET, algorithm="HS256")
    return jsonify(token=token, expires_in=TOKEN_TTL, bound_device=claims["dev"])


# ---------------------------------------------------------------------------
# PEP: every /api request goes through the PDP. No exceptions, no "internal" bypass.
# ---------------------------------------------------------------------------
@app.before_request
def policy_enforcement_point():
    if not request.path.startswith("/api/"):
        return None
    decision = pdp.evaluate(request.method, request.path, request.headers)
    zt_audit.log_decision(decision, request.method, request.path,
                          request.remote_addr, request.headers.get("X-Device-ID"))
    if not decision.allow:
        status = 401 if decision.check == "identity" else 403
        return jsonify(decision="DENY", check=decision.check, reason=decision.reason), status
    g.user = decision.user
    return None


# ---------------------------------------------------------------------------
# Business endpoints - same as the BEFORE app. Security lives in the PEP/PDP.
# ---------------------------------------------------------------------------
@app.get("/api/me")
def me():
    u = USERS[g.user]
    return jsonify(username=g.user, role=u["role"], dept=u["dept"])


@app.get("/api/records/<username>")
def get_record(username):
    if username not in RECORDS:
        return jsonify(error="not found"), 404
    return jsonify(owner=username, record=RECORDS[username])


@app.get("/api/admin/users")
def admin_list_users():
    return jsonify(users=[{"username": u, "role": d["role"], "email": d["email"]} for u, d in USERS.items()])


@app.post("/api/admin/users/<username>/promote")
def admin_promote(username):
    if username not in USERS:
        return jsonify(error="not found"), 404
    USERS[username]["role"] = "admin"
    return jsonify(message=f"{username} is now admin")


@app.post("/logout")
def logout():
    """Revoke the current token so it cannot be used again, even before it expires."""
    auth = request.headers.get("Authorization", "")
    try:
        claims = jwt.decode(auth[7:], SECRET, algorithms=["HS256"])
        REVOKED.add(claims["jti"])
    except jwt.InvalidTokenError:
        pass
    return jsonify(message="logged out")


@app.get("/health")
def health():
    return jsonify(app="after (zero trust)", status="ok", token_ttl=TOKEN_TTL)


if __name__ == "__main__":
    port = int(os.environ.get("AFTER_PORT", "5001"))
    print(f"[AFTER] Zero Trust app on http://127.0.0.1:{port}  (token TTL = {TOKEN_TTL}s)")
    app.run(host="127.0.0.1", port=port, debug=False)

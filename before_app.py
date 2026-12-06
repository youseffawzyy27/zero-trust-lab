"""
before_app.py - BEFORE: classic perimeter ("castle and moat") trust model.

The app assumes that anyone who got "inside" (logged in once) is trusted:
  * one login gives a random session token that NEVER expires
  * the token is the only thing checked - no device check
  * no role check and no ownership check -> every logged-in user can reach
    every endpoint, including the admin API (no least privilege)
  * nothing is logged

Run:  python before_app.py          (listens on http://127.0.0.1:5000)
THIS APP IS INTENTIONALLY INSECURE. Run it only on your own machine.
"""
import os
import secrets

from flask import Flask, jsonify, request

import lab_data

app = Flask(__name__)

USERS = lab_data.fresh_users()
RECORDS = lab_data.fresh_records()
SESSIONS = {}  # token -> username   (no expiry time is stored at all)


def bearer_token():
    """Read the token from 'Authorization: Bearer <token>'."""
    auth = request.headers.get("Authorization", "")
    return auth[7:].strip() if auth.startswith("Bearer ") else None


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify(error="bad credentials"), 401

    token = secrets.token_hex(16)
    SESSIONS[token] = username
    # FLAW 1: long-lived token - valid until the server restarts
    return jsonify(token=token, expires_in="never")


@app.before_request
def perimeter_gate():
    """The only 'security': you are inside if you hold any valid token."""
    if request.path.startswith("/api/"):
        if SESSIONS.get(bearer_token()) is None:
            return jsonify(error="login required"), 401
        # FLAW 2: no device check   FLAW 3: no role / ownership check
        # FLAW 4: no logging of who accessed what


@app.get("/api/records/<username>")
def get_record(username):
    # FLAW 3 in action: any user can read ANY employee's record (IDOR / lateral movement)
    if username not in RECORDS:
        return jsonify(error="not found"), 404
    return jsonify(owner=username, record=RECORDS[username])


@app.get("/api/admin/users")
def admin_list_users():
    # FLAW 3 again: admin API open to every logged-in user
    return jsonify(users=[{"username": u, "role": d["role"], "email": d["email"]} for u, d in USERS.items()])


@app.post("/api/admin/users/<username>/promote")
def admin_promote(username):
    if username not in USERS:
        return jsonify(error="not found"), 404
    USERS[username]["role"] = "admin"  # privilege escalation if a normal user can call this
    return jsonify(message=f"{username} is now admin")


@app.get("/health")
def health():
    return jsonify(app="before (perimeter trust)", status="ok")


if __name__ == "__main__":
    port = int(os.environ.get("BEFORE_PORT", "5000"))
    print(f"[BEFORE] Perimeter-trust app on http://127.0.0.1:{port}  (intentionally vulnerable)")
    app.run(host="127.0.0.1", port=port, debug=False)

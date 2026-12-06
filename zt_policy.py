"""
zt_policy.py - Policy Decision Point (PDP) for the Zero Trust app.

NIST SP 800-207 splits Zero Trust access control into:
  * PDP (Policy Decision Point)   -> decides ALLOW or DENY   (this file)
  * PEP (Policy Enforcement Point) -> sits in front of the app and enforces
                                      the decision           (after_app.py)

The PDP evaluates EVERY request with three groups of checks. The request must
pass all of them; the first failure stops evaluation (default deny).

  1. IDENTITY  - short-lived signed token (JWT), not expired, not revoked,
                 user still exists in the directory
  2. DEVICE    - request carries a valid device proof (HMAC signature made
                 with the device's secret key), the device is registered to
                 THIS user, the token is bound to this device, and the device
                 is compliant (posture check)
  3. PRIVILEGE - least privilege: an explicit rule must allow this user's
                 CURRENT role to do this action on this resource

Note what is NOT checked: the client IP / network location. In Zero Trust,
being "inside the network" gives no trust at all.
"""
import hmac
import re
import time
from dataclasses import dataclass
from typing import Optional

import jwt  # PyJWT

import device_agent

MAX_CLOCK_SKEW = 30  # seconds a device signature stays valid (anti-replay)


@dataclass
class Decision:
    allow: bool
    check: str            # which check made the decision: identity / device / privilege / policy
    reason: str
    user: Optional[str] = None


# ---------------------------------------------------------------------------
# Access policy table (least privilege). Anything not listed is DENIED.
#   (HTTP method, path regex, rule)
#   rule "self"           -> any role, but only your own resource
#   rule "self_or_admin"  -> owner of the resource, or an admin
#   rule "admin"          -> admin role only
# ---------------------------------------------------------------------------
POLICY = [
    ("GET",  re.compile(r"^/api/me$"),                                "self"),
    ("GET",  re.compile(r"^/api/records/(?P<owner>[a-z0-9_]+)$"),    "self_or_admin"),
    ("GET",  re.compile(r"^/api/admin/users$"),                       "admin"),
    ("POST", re.compile(r"^/api/admin/users/[a-z0-9_]+/promote$"),    "admin"),
]


class PolicyDecisionPoint:
    def __init__(self, secret: str, users: dict, devices: dict, revoked: set):
        self.secret = secret
        self.users = users        # directory - read live on every request
        self.devices = devices    # device inventory
        self.revoked = revoked    # revoked token IDs (jti) after logout

    # ------------------------------------------------------------------ device
    def verify_device(self, username: str, method: str, path: str, headers) -> Optional[str]:
        """Return None if the device proof is valid, else a reason string."""
        dev_id = headers.get("X-Device-ID")
        ts = headers.get("X-Device-Time")
        sig = headers.get("X-Device-Signature")
        if not (dev_id and ts and sig):
            return "missing device proof (X-Device-ID / X-Device-Time / X-Device-Signature)"

        device = self.devices.get(dev_id)
        if device is None:
            return f"unknown device '{dev_id}'"
        if device["owner"] != username:
            return f"device '{dev_id}' is not registered to '{username}'"
        if not device["compliant"]:
            return f"device '{dev_id}' failed posture check ({device['os']})"

        try:
            age = abs(time.time() - int(ts))
        except ValueError:
            return "bad device timestamp"
        if age > MAX_CLOCK_SKEW:
            return "device signature too old (possible replay)"

        expected = device_agent.sign(device["key"], method, path, ts)
        if not hmac.compare_digest(expected, sig):   # constant-time compare
            return "invalid device signature (request not made by the real device)"
        return None

    # ---------------------------------------------------------------- evaluate
    def evaluate(self, method: str, path: str, headers) -> Decision:
        # ---- 1. IDENTITY -----------------------------------------------------
        auth = headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return Decision(False, "identity", "no bearer token")
        try:
            claims = jwt.decode(auth[7:].strip(), self.secret, algorithms=["HS256"],
                                options={"require": ["sub", "exp", "jti", "dev"]})
        except jwt.ExpiredSignatureError:
            return Decision(False, "identity", "token expired - user must re-authenticate")
        except jwt.InvalidTokenError as e:
            return Decision(False, "identity", f"invalid token ({e.__class__.__name__})")

        username = claims["sub"]
        if claims["jti"] in self.revoked:
            return Decision(False, "identity", "token was revoked (logged out)", username)
        user = self.users.get(username)
        if user is None:
            return Decision(False, "identity", "user no longer exists", username)

        # ---- 2. DEVICE -------------------------------------------------------
        problem = self.verify_device(username, method, path, headers)
        if problem:
            return Decision(False, "device", problem, username)
        if headers.get("X-Device-ID") != claims["dev"]:
            return Decision(False, "device", "token is bound to a different device", username)

        # ---- 3. PRIVILEGE (least privilege, default deny) ----------------------
        role = user["role"]  # CURRENT role from directory, not a stale value in the token
        for rule_method, pattern, rule in POLICY:
            match = pattern.match(path)
            if rule_method != method or not match:
                continue
            if rule == "self":
                return Decision(True, "policy", "own profile", username)
            if rule == "self_or_admin":
                owner = match.group("owner")
                if owner == username:
                    return Decision(True, "policy", "owner of resource", username)
                if role == "admin":
                    return Decision(True, "policy", "admin role", username)
                return Decision(False, "privilege", f"'{username}' may not read '{owner}' data", username)
            if rule == "admin":
                if role == "admin":
                    return Decision(True, "policy", "admin role", username)
                return Decision(False, "privilege", f"role '{role}' cannot use admin API", username)

        return Decision(False, "privilege", "no policy rule allows this request (default deny)", username)

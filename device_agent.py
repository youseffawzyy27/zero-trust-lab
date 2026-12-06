"""
device_agent.py - Client-side "device proof" helper.

In a real Zero Trust deployment the device proves who it is with a client
certificate (mTLS) or a hardware-backed key (TPM). Here we simulate that with
an HMAC signature:

    signature = HMAC-SHA256(device_key, METHOD + "\n" + PATH + "\n" + TIMESTAMP)

The device key never leaves the device. So an attacker who steals only the
bearer token cannot produce a valid signature, and the token alone is useless.
The timestamp stops an old signature from being replayed later.
"""
import hashlib
import hmac
import time


def sign(device_key: str, method: str, path: str, timestamp: str) -> str:
    """Create the HMAC signature for one request."""
    message = f"{method.upper()}\n{path}\n{timestamp}".encode()
    return hmac.new(device_key.encode(), message, hashlib.sha256).hexdigest()


def device_headers(device_id: str, device_key: str, method: str, path: str) -> dict:
    """Build the three headers a trusted device adds to every request."""
    ts = str(int(time.time()))
    return {
        "X-Device-ID": device_id,
        "X-Device-Time": ts,
        "X-Device-Signature": sign(device_key, method, path, ts),
    }

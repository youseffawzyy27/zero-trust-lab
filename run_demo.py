"""
run_demo.py - One command for the live demo.

Starts both apps, runs the same attack against each one, runs the legitimate
user checks on the Zero Trust app, then stops the servers.

    python run_demo.py
"""
import os
import subprocess
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))


def start(script, env_extra):
    env = dict(os.environ, **env_extra)
    return subprocess.Popen([sys.executable, script], cwd=HERE, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_ready(url):
    for _ in range(50):
        try:
            if requests.get(url, timeout=1).ok:
                return
        except requests.ConnectionError:
            time.sleep(0.2)
    raise SystemExit(f"Server at {url} did not start")


def run(args):
    subprocess.run([sys.executable] + args, cwd=HERE)


if __name__ == "__main__":
    # short token lifetime so the expiry test finishes quickly during the demo
    servers = [start("before_app.py", {}), start("after_app.py", {"ZT_TOKEN_TTL": "8"})]
    try:
        wait_ready("http://127.0.0.1:5000/health")
        wait_ready("http://127.0.0.1:5001/health")

        print("#" * 70 + "\n# 1) ATTACK ON THE BEFORE APP (perimeter trust)\n" + "#" * 70)
        run(["attack.py", "--target", "before"])

        print("\n" + "#" * 70 + "\n# 2) SAME ATTACK ON THE AFTER APP (zero trust)\n" + "#" * 70)
        run(["attack.py", "--target", "after", "--test-expiry"])

        print("\n" + "#" * 70 + "\n# 3) LEGITIMATE USERS ON THE AFTER APP\n" + "#" * 70)
        run(["legit_users.py"])

        print("\nAll Zero Trust decisions are in audit.log")
    finally:
        for s in servers:
            s.terminate()

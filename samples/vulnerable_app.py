"""Intentionally vulnerable demo app for LLM Vuln Hunter.

DO NOT DEPLOY. Every route below contains a planted, well-known vulnerability
so the scanner has realistic material to find. This file exists only to
demonstrate the tool against a safe, self-owned target.
"""
import os
import sqlite3
import subprocess
import pickle
import hashlib
import random

from flask import Flask, request

app = Flask(__name__)

DB_PASSWORD = "P@ssw0rd123!"        # CWE-798: hardcoded credential
app.config["DEBUG"] = True          # CWE-489: debug enabled


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # CWE-78: OS command injection via string concat into os.system
    return str(os.system("ping -c 1 " + host))


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # CWE-89: SQL injection via string formatting
    cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)
    return str(cur.fetchall())


@app.route("/read")
def read_file():
    name = request.args.get("name")
    # CWE-22: path traversal via user-controlled filename
    with open("/var/data/" + name) as f:
        return f.read()


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    import requests
    # CWE-918 (SSRF) + CWE-295 (TLS verification disabled)
    return requests.get(url, verify=False).text


@app.route("/load")
def load_obj():
    blob = request.data
    # CWE-502: insecure deserialization of attacker-controlled bytes
    return str(pickle.loads(blob))


@app.route("/run")
def run_cmd():
    cmd = request.args.get("cmd")
    # CWE-78: subprocess with shell=True on user input
    return subprocess.check_output(cmd, shell=True)


def make_token(user):
    # CWE-327 (weak hash) + CWE-330 (insecure randomness)
    seed = random.randint(0, 9999)
    return hashlib.md5(f"{user}{seed}".encode()).hexdigest()


if __name__ == "__main__":
    app.run(debug=True)

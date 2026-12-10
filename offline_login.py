#!/usr/bin/env python3
"""
Offline account gate for the standalone Vape V4 build.

First run  : asks you to create a username and password.
Later runs : asks for that username/password before anything launches.
Online     : always disabled - this build has no Vape Online backend.

Usage:
    python offline_login.py            # create (first run) or log in
    python offline_login.py --launch   # log in and start the client
    python offline_login.py --reset    # delete the local account
"""

import getpass
import hashlib
import json
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ACCOUNT_DIR = Path.home() / ".vapeoffline"
ACCOUNT_FILE = ACCOUNT_DIR / "account.json"
PBKDF2_ITERATIONS = 240_000
CLIENT_CANDIDATES = (
    "client.exe",
    "vape_v4_rewrite.exe",
    "Vape421Injector.exe",
    "build/Release/vape_v4_rewrite.exe",
    "build/native/dist/Vape421Injector.exe",
)


def load_account():
    if not ACCOUNT_FILE.is_file():
        return None
    try:
        return json.loads(ACCOUNT_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print("[!] Account file is unreadable. Run with --reset.")
        sys.exit(1)


def save_account(username, password):
    ACCOUNT_DIR.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    account = {
        "username": username,
        "salt": salt.hex(),
        "hash": digest.hex(),
        "iterations": PBKDF2_ITERATIONS,
        "created": datetime.now(timezone.utc).isoformat(),
    }
    ACCOUNT_FILE.write_text(json.dumps(account, indent=2), encoding="utf-8")


def verify(account, username, password):
    if username.lower() != account["username"].lower():
        return False
    salt = bytes.fromhex(account["salt"])
    expected = bytes.fromhex(account["hash"])
    iterations = int(account.get("iterations", PBKDF2_ITERATIONS))
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return secrets.compare_digest(actual, expected)


def create_account():
    print("=== Vape V4 (offline) - create your account ===")
    while True:
        username = input("Username: ").strip()
        if 3 <= len(username) <= 32 and username.replace("_", "").replace("-", "").isalnum():
            break
        print("[!] 3-32 characters, letters/numbers/_/- only.")
    while True:
        password = getpass.getpass("Password: ")
        if len(password) >= 4:
            break
        print("[!] Password must be at least 4 characters.")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("[!] Passwords do not match.")
        return None
    save_account(username, password)
    print(f"[+] Account '{username}' created locally.")
    return load_account()


def login(account):
    print(f"=== Vape V4 (offline) - log in as {account['username']} ===")
    for attempt in range(1, 4):
        username = input("Username: ").strip()
        password = getpass.getpass("Password: ")
        if verify(account, username, password):
            print("[+] Login successful.")
            print("[i] Online features are disabled in this offline build.")
            return True
        print(f"[!] Wrong username or password ({attempt}/3).")
    print("[!] Too many failed attempts.")
    return False


def launch_client():
    base = Path(__file__).resolve().parent
    for relative in CLIENT_CANDIDATES:
        candidate = base / relative
        if candidate.is_file():
            print(f"[i] Starting {candidate.name} ...")
            subprocess.Popen([str(candidate)], cwd=str(candidate.parent))
            return True
    print("[i] Client executable not found next to this script.")
    print("    Build it first, or place client.exe beside offline_login.py.")
    return False


def main():
    if "--reset" in sys.argv[1:]:
        if ACCOUNT_FILE.is_file():
            ACCOUNT_FILE.unlink()
            print("[+] Local account deleted.")
        else:
            print("[i] No local account exists.")
        return

    account = load_account()
    if account is None:
        account = create_account()
        if account is None:
            return

    if not login(account):
        return

    if "--launch" in sys.argv[1:]:
        launch_client()
    else:
        print("[i] Run with --launch to open the client.")


if __name__ == "__main__":
    main()

"""Local patient lookup. First run: python testCode.py --setup"""

import argparse
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path

BASE = Path(__file__).resolve().parent
ACCOUNT = BASE / "account.json"


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1,
                          maxmem=64 * 1024**2)


def setup():
    username = input("Choose a username: ").strip()
    password = getpass.getpass("Choose a passphrase (at least 15 characters): ")
    if not username or len(password) < 15:
        raise ValueError("Enter a username and a longer passphrase.")
    salt = os.urandom(16)
    record = dict(user=username, salt=salt.hex(), verifier=password_hash(password, salt).hex())
    fd = os.open(ACCOUNT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(record, stream)
    print("Local account created.")


def login(username, password):
    record = json.loads(ACCOUNT.read_text(encoding="utf-8"))
    candidate = password_hash(password, bytes.fromhex(record["salt"]))
    return hmac.compare_digest(candidate, bytes.fromhex(record["verifier"])) and username == record["user"]


def get_patient_data(patient_id):
    if not (patient_id.isascii() and patient_id.isdigit() and len(patient_id) <= 16):
        raise ValueError("Enter a numeric ID of up to 16 digits.")
    directory = BASE / "data"
    path = (directory / (patient_id + ".txt")).resolve()
    if path.parent != directory:
        raise ValueError("Invalid record location.")
    return path.read_text(encoding="utf-8")


def generate_hash(data):
    return hashlib.sha256(data.encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--setup", action="store_true", help="create the first local account")
    args = parser.parse_args()
    if args.setup:
        setup()
    elif login(input("Username: "), getpass.getpass()):
        record = get_patient_data(input("Patient ID: "))
        print(record)
        print("Record SHA-256:", generate_hash(record))
    else:
        print("Login failed.")


if __name__ == "__main__":
    try:
        main()
    except FileExistsError:
        print("An account already exists.")
    except FileNotFoundError:
        print("Account or patient file missing. Use --setup before the first login.")
    except (ValueError, OSError, KeyError, EOFError, KeyboardInterrupt):
        print("Unable to complete the request.")

"""Console patient registry. Requires cryptography. Run: python patient_registry.py"""

import argparse
import getpass
import hashlib
import hmac
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_DB = Path(__file__).with_name("patients.db")


def open_registry(db, passphrase):
    if len(passphrase) < 15:
        raise ValueError("Use a passphrase of at least 15 characters.")
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB, verifier BLOB)")
        db.execute("CREATE TABLE IF NOT EXISTS patients (id TEXT PRIMARY KEY, nonce BLOB NOT NULL, encrypted_name BLOB NOT NULL, sha256 TEXT NOT NULL)")
        settings = db.execute("SELECT salt, verifier FROM settings WHERE id=1").fetchone()
        salt = settings[0] if settings else os.urandom(16)
        key = hashlib.scrypt(passphrase.encode(), salt=salt, n=2**15, r=8, p=1,
                             maxmem=64 * 1024**2, dklen=32)
        verifier = hmac.digest(key, b"registry unlock v1", "sha256")
        if settings:
            if not hmac.compare_digest(settings[1], verifier):
                raise ValueError("Could not unlock this registry.")
        else:
            db.execute("INSERT INTO settings VALUES (1, ?, ?)", (salt, verifier))
    return AESGCM(key)


def validate_id(patient_id):
    if not (patient_id.isascii() and patient_id.isdigit() and len(patient_id) <= 16):
        raise ValueError("Patient ID must contain 1 to 16 digits.")


def digest(patient_id, nonce, encrypted):
    return hashlib.sha256(patient_id.encode("ascii") + b"\x00" + nonce + encrypted).hexdigest()


def register(db, cipher, patient_id, name):
    validate_id(patient_id)
    name = name.strip()
    if not (1 <= len(name) <= 100 and name.isprintable()):
        raise ValueError("Enter a printable name between 1 and 100 characters.")
    nonce = os.urandom(12)
    encrypted = cipher.encrypt(nonce, name.encode(), patient_id.encode("ascii"))
    with db:
        db.execute("INSERT INTO patients VALUES (?, ?, ?, ?)",
                   (patient_id, nonce, encrypted, digest(patient_id, nonce, encrypted)))


def lookup(db, cipher, patient_id):
    validate_id(patient_id)
    row = db.execute("SELECT nonce, encrypted_name, sha256 FROM patients WHERE id=?", (patient_id,)).fetchone()
    if row is None:
        return None
    nonce, encrypted, saved_hash = row
    if not hmac.compare_digest(digest(patient_id, nonce, encrypted), saved_hash):
        raise ValueError("Record failed its integrity check.")
    return cipher.decrypt(nonce, encrypted, patient_id.encode("ascii")).decode()


def menu(db, cipher):
    while True:
        choice = input("[R]egister  [S]earch  [Q]uit > ").strip().lower()
        try:
            if choice == "q":
                return
            if choice == "r":
                patient_id = input("Patient ID: ")
                validate_id(patient_id)
                register(db, cipher, patient_id, input("Patient name: "))
                print("Registered ID", patient_id)
            elif choice == "s":
                patient_id = input("Patient ID: ")
                name = lookup(db, cipher, patient_id)
                print(f"{patient_id} | {name}" if name is not None else "Patient not found.")
            else:
                print("Choose R, S or Q.")
        except sqlite3.IntegrityError:
            print("That ID already exists.")
        except ValueError as error:
            print(error)
        except InvalidTag:
            print("Record authentication failed.")
        except (sqlite3.Error, TypeError, OverflowError):
            print("Unable to read or save the record.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    args = parser.parse_args()
    try:
        password = getpass.getpass("Registry passphrase: ")
        with closing(sqlite3.connect(args.db)) as db:
            menu(db, open_registry(db, password))
    except (EOFError, KeyboardInterrupt):
        print("\nRegistry closed.")
    except ValueError as error:
        print(error)
    except (OSError, sqlite3.Error, TypeError):
        print("Unable to open the registry database.")


if __name__ == "__main__":
    main()

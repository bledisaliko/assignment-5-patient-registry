import sqlite3
from contextlib import closing

import pytest
from cryptography.exceptions import InvalidTag

from patient_registry import digest, lookup, open_registry, register


@pytest.fixture
def registry():
    with closing(sqlite3.connect(":memory:")) as db:
        yield db, open_registry(db, "fictional test fixture only")


def test_register_and_find(registry):
    db, cipher = registry
    register(db, cipher, "01001", "Robin Vale")
    assert lookup(db, cipher, "01001") == "Robin Vale"
    ciphertext = db.execute("SELECT encrypted_name FROM patients").fetchone()[0]
    assert b"Robin Vale" not in ciphertext


def test_invalid_id_is_rejected(registry):
    db, cipher = registry
    with pytest.raises(ValueError, match="digits"):
        register(db, cipher, "A100", "Robin Vale")
    assert db.execute("SELECT COUNT(*) FROM patients").fetchone()[0] == 0


def test_missing_patient(registry):
    assert lookup(*registry, "9999") is None


def test_changed_record_fails_authentication(registry):
    db, cipher = registry
    register(db, cipher, "1001", "Robin Vale")
    nonce, encrypted = db.execute("SELECT nonce, encrypted_name FROM patients").fetchone()
    changed = bytes([encrypted[0] ^ 1]) + encrypted[1:]
    with db:
        db.execute("UPDATE patients SET encrypted_name=?, sha256=? WHERE id=?",
                   (changed, digest("1001", nonce, changed), "1001"))
    with pytest.raises(InvalidTag):
        lookup(db, cipher, "1001")

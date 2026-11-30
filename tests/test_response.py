"""Tests for receiver/response.py - Member 5 (Faiyaj)"""
import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from sender.command import create_command
from crypto.signatures import generate_owner_keypair
from crypto.aes_gcm import generate_session_key, encrypt_message
from receiver.response import create_response, protect_response, open_response


@pytest.fixture(scope="module")
def vehicle_keys():
    # Any RSA-2048 key pair works for the vehicle; Member 4 will provide
    # generate_vehicle_keys(), which can replace this later.
    return generate_owner_keypair()


@pytest.fixture(scope="module")
def other_keys():
    return generate_owner_keypair()


COMMAND = create_command("CAR-001", "UNLOCK", 42, "2026-11-25T21:00:00Z")


def test_response_echoes_sequence_number():
    r = create_response(COMMAND)
    assert r["sequence_number"] == 42
    assert r["status"] == "SUCCESS" and r["vehicle_id"] == "CAR-001"


def test_invalid_status_rejected():
    with pytest.raises(ValueError):
        create_response(COMMAND, status="MAYBE")


def test_sign_encrypt_then_decrypt_verify(vehicle_keys):
    priv, pub = vehicle_keys
    key = generate_session_key()
    r = create_response(COMMAND, details="doors unlocked")
    nonce, ct, tag = protect_response(r, priv, key)
    assert open_response(nonce, ct, tag, pub, key, expected_sequence_number=42) == r


def test_response_is_encrypted(vehicle_keys):
    priv, _ = vehicle_keys
    nonce, ct, tag = protect_response(create_response(COMMAND), priv, generate_session_key())
    assert b"UNLOCK" not in ct and b"SUCCESS" not in ct


def test_new_nonce_every_response(vehicle_keys):
    priv, _ = vehicle_keys
    key = generate_session_key()
    r = create_response(COMMAND)
    n1, c1, _ = protect_response(r, priv, key)
    n2, c2, _ = protect_response(r, priv, key)
    assert n1 != n2 and c1 != c2


def test_modified_ciphertext_rejected(vehicle_keys):
    priv, pub = vehicle_keys
    key = generate_session_key()
    nonce, ct, tag = protect_response(create_response(COMMAND), priv, key)
    tampered = bytes([ct[0] ^ 1]) + ct[1:]
    with pytest.raises(InvalidTag):
        open_response(nonce, tampered, tag, pub, key)


def test_wrong_vehicle_key_rejected(vehicle_keys, other_keys):
    priv, _ = vehicle_keys
    _, other_pub = other_keys
    key = generate_session_key()
    nonce, ct, tag = protect_response(create_response(COMMAND), priv, key)
    with pytest.raises(InvalidSignature):
        open_response(nonce, ct, tag, other_pub, key)


def test_wrong_session_key_rejected(vehicle_keys):
    priv, pub = vehicle_keys
    nonce, ct, tag = protect_response(create_response(COMMAND), priv, generate_session_key())
    with pytest.raises(InvalidTag):
        open_response(nonce, ct, tag, pub, generate_session_key())


def test_response_for_other_command_rejected(vehicle_keys):
    priv, pub = vehicle_keys
    key = generate_session_key()
    nonce, ct, tag = protect_response(create_response(COMMAND), priv, key)
    with pytest.raises(ValueError):
        open_response(nonce, ct, tag, pub, key, expected_sequence_number=43)


def test_replayed_response_detected_by_sequence(vehicle_keys):
    # An attacker replays an old valid response (seq 42) when the app waits for seq 43.
    priv, pub = vehicle_keys
    key = generate_session_key()
    old = protect_response(create_response(COMMAND), priv, key)
    with pytest.raises(ValueError):
        open_response(*old, pub, key, expected_sequence_number=43)


def test_command_ciphertext_not_accepted_as_response(vehicle_keys):
    # Something encrypted without the RESPONSE label must not open as a response.
    _, pub = vehicle_keys
    key = generate_session_key()
    nonce, ct, tag = encrypt_message(b"\x00\x00\x00\x01xsig", key)
    with pytest.raises(InvalidTag):
        open_response(nonce, ct, tag, pub, key)

import os

import pytest
from cryptography.exceptions import InvalidSignature

from crypto.signatures import (
    generate_owner_keypair,
    sign_command,
    sign_payload,
    verify_payload,
)
from sender.command import create_command, serialize_command


def test_sign_verify_roundtrip(owner_keypair):
    private_key, public_key = owner_keypair
    cmd = create_command("CAR_001", "UNLOCK", 1, "2026-11-20T13:00:00Z")
    payload = serialize_command(cmd)
    signature = sign_payload(payload, private_key)
    verify_payload(payload, signature, public_key)


def test_tampered_payload_fails(owner_keypair):
    private_key, public_key = owner_keypair
    cmd = create_command("CAR_001", "UNLOCK", 1, "2026-11-20T13:00:00Z")
    payload = serialize_command(cmd)
    signature = sign_payload(payload, private_key)
    bad = bytearray(payload)
    bad[-1] ^= 1
    with pytest.raises(InvalidSignature):
        verify_payload(bytes(bad), signature, public_key)


def test_wrong_public_key_fails(owner_keypair):
    private_key, _ = owner_keypair
    _, other_public = generate_owner_keypair()
    payload = serialize_command(
        create_command("CAR_001", "UNLOCK", 1, "2026-11-20T13:00:00Z")
    )
    signature = sign_payload(payload, private_key)
    with pytest.raises(InvalidSignature):
        verify_payload(payload, signature, other_public)


def test_invalid_signature_bytes(owner_keypair):
    _, public_key = owner_keypair
    payload = serialize_command(
        create_command("CAR_001", "UNLOCK", 1, "2026-11-20T13:00:00Z")
    )
    with pytest.raises(InvalidSignature):
        verify_payload(payload, os.urandom(256), public_key)


def test_sign_command_helper(owner_keypair):
    private_key, public_key = owner_keypair
    cmd = create_command("CAR_001", "LOCK", 2, "2026-11-20T13:00:00Z")
    payload, signature = sign_command(cmd, private_key)
    assert payload == serialize_command(cmd)
    verify_payload(payload, signature, public_key)


def test_type_errors_sign_payload(owner_keypair):
    private_key, _ = owner_keypair
    with pytest.raises(TypeError):
        sign_payload("not bytes", private_key)


def test_type_errors_verify_payload(owner_keypair):
    _, public_key = owner_keypair
    with pytest.raises(TypeError):
        verify_payload("not bytes", b"sig", public_key)
    with pytest.raises(TypeError):
        verify_payload(b"payload", "not bytes", public_key)


def test_empty_payload_rejected(owner_keypair):
    private_key, public_key = owner_keypair
    with pytest.raises(ValueError):
        sign_payload(b"", private_key)
    payload = serialize_command(
        create_command("CAR_001", "UNLOCK", 1, "2026-11-20T13:00:00Z")
    )
    with pytest.raises(ValueError):
        verify_payload(b"", sign_payload(payload, private_key), public_key)


def test_empty_signature_rejected(owner_keypair):
    _, public_key = owner_keypair
    payload = serialize_command(
        create_command("CAR_001", "UNLOCK", 1, "2026-11-20T13:00:00Z")
    )
    with pytest.raises(ValueError):
        verify_payload(payload, b"", public_key)
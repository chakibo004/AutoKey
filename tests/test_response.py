import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from sender.command import create_command
from crypto.signatures import generate_owner_keypair
from crypto.aes_gcm import generate_session_key
from receiver.response import create_response, protect_response, open_response

COMMAND = create_command("CAR-001", "UNLOCK", 42, "2026-11-25T21:00:00Z")


@pytest.fixture(scope="module")
def vehicle_keys():
    return generate_owner_keypair()


def test_sign_encrypt_then_decrypt_verify(vehicle_keys):
    priv, pub = vehicle_keys
    key = generate_session_key()
    response = create_response(COMMAND)
    assert open_response(*protect_response(response, priv, key), pub, key,
                         expected_sequence_number=42) == response


def test_new_nonce_every_response(vehicle_keys):
    priv, _ = vehicle_keys
    key = generate_session_key()
    response = create_response(COMMAND)
    assert protect_response(response, priv, key)[0] != protect_response(response, priv, key)[0]


def test_modified_response_rejected(vehicle_keys):
    priv, pub = vehicle_keys
    key = generate_session_key()
    nonce, ct, tag = protect_response(create_response(COMMAND), priv, key)
    with pytest.raises(InvalidTag):
        open_response(nonce, bytes([ct[0] ^ 1]) + ct[1:], tag, pub, key)


def test_wrong_vehicle_key_rejected(vehicle_keys):
    priv, _ = vehicle_keys
    _, other_pub = generate_owner_keypair()
    key = generate_session_key()
    with pytest.raises(InvalidSignature):
        open_response(*protect_response(create_response(COMMAND), priv, key), other_pub, key)


def test_response_for_other_command_rejected(vehicle_keys):
    priv, pub = vehicle_keys
    key = generate_session_key()
    with pytest.raises(ValueError):
        open_response(*protect_response(create_response(COMMAND), priv, key), pub, key,
                      expected_sequence_number=43)

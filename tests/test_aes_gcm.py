import pytest
from cryptography.exceptions import InvalidTag

from crypto.aes_gcm import (
    decrypt_message,
    encrypt_message,
    generate_session_key,
    pack_signed_command,
    unpack_signed_command,
)
from crypto.signatures import sign_command, verify_payload
from sender.command import create_command

PLAINTEXT = b'{"command":"UNLOCK","sequence_number":1,"vehicle_id":"CAR_001"}'


def flip_one_bit(data: bytes) -> bytes:
    changed = bytearray(data)
    changed[0] ^= 0x01
    return bytes(changed)


def test_encrypt_decrypt_signed_command(owner_keypair):
    private_key, public_key = owner_keypair
    command = create_command("CAR_001", "UNLOCK", 1, "2026-11-20T13:00:00Z")
    payload, signature = sign_command(command, private_key)
    key = generate_session_key()

    signed_command = pack_signed_command(payload, signature)
    nonce, ciphertext, tag = encrypt_message(signed_command, key)

    recovered_payload, recovered_signature = unpack_signed_command(
        decrypt_message(nonce, ciphertext, tag, key)
    )
    assert recovered_payload == payload
    verify_payload(recovered_payload, recovered_signature, public_key)


def test_fresh_nonce_for_every_encryption():
    key = generate_session_key()
    first_nonce, first_ciphertext, _ = encrypt_message(PLAINTEXT, key)
    second_nonce, second_ciphertext, _ = encrypt_message(PLAINTEXT, key)

    assert first_nonce != second_nonce
    assert first_ciphertext != second_ciphertext


def test_decrypt_rejects_modified_inputs():
    key = generate_session_key()
    aad = b"vehicle=CAR_001"  # aad means "associated authenticated data" and is optional, but recommended for extra security.
    nonce, ciphertext, tag = encrypt_message(PLAINTEXT, key, aad)
    assert decrypt_message(nonce, ciphertext, tag, key, aad) == PLAINTEXT

    with pytest.raises(InvalidTag):
        decrypt_message(nonce, flip_one_bit(ciphertext), tag, key, aad)
    with pytest.raises(InvalidTag):
        decrypt_message(nonce, ciphertext, flip_one_bit(tag), key, aad)
    with pytest.raises(InvalidTag):
        decrypt_message(flip_one_bit(nonce), ciphertext, tag, key, aad)
    with pytest.raises(InvalidTag):
        decrypt_message(nonce, ciphertext, tag, generate_session_key(), aad)
    with pytest.raises(InvalidTag):
        decrypt_message(nonce, ciphertext, tag, key, b"vehicle=CAR_002")

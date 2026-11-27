import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from crypto.aes_gcm import (
    decrypt_message,
    encrypt_message,
    generate_session_key,
    pack_signed_command,
    unpack_signed_command,
)
from crypto.key_exchange import (
    SessionKeyRecoveryError,
    decrypt_session_key,
    encrypt_session_key,
    generate_vehicle_keypair,
)
from crypto.signatures import sign_command, sign_payload, verify_payload
from sender.command import create_command, serialize_command

_OAEP_SHA256 = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


@pytest.fixture(scope="module")
def vehicle_keypair():
    return generate_vehicle_keypair()


@pytest.fixture(scope="module")
def other_vehicle_keypair():
    return generate_vehicle_keypair()


def flip_bit(data: bytes, index: int) -> bytes:
    changed = bytearray(data)
    changed[index] ^= 0x01
    return bytes(changed)


# --- Vehicle RSA key generation ---------------------------------------------

def test_vehicle_keypair_parameters(vehicle_keypair):
    private_key, public_key = vehicle_keypair
    assert isinstance(private_key, rsa.RSAPrivateKey)
    assert isinstance(public_key, rsa.RSAPublicKey)
    assert public_key.key_size == 2048
    assert public_key.public_numbers().e == 65537
    assert private_key.public_key().public_numbers() == public_key.public_numbers()


def test_vehicle_keypairs_are_independent(vehicle_keypair, other_vehicle_keypair, owner_keypair):
    vehicle_n = vehicle_keypair[1].public_numbers().n
    assert vehicle_n != other_vehicle_keypair[1].public_numbers().n
    assert vehicle_n != owner_keypair[1].public_numbers().n


# --- RSA-OAEP encryption and recovery ---------------------------------------

def test_encrypt_decrypt_roundtrip(vehicle_keypair):
    private_key, public_key = vehicle_keypair
    session_key = generate_session_key()

    encrypted = encrypt_session_key(session_key, public_key)

    assert isinstance(encrypted, bytes)
    assert len(encrypted) == public_key.key_size // 8
    assert session_key not in encrypted
    assert decrypt_session_key(encrypted, private_key) == session_key


def test_oaep_encryption_is_randomized(vehicle_keypair):
    private_key, public_key = vehicle_keypair
    session_key = generate_session_key()

    first = encrypt_session_key(session_key, public_key)
    second = encrypt_session_key(session_key, public_key)

    assert first != second
    assert decrypt_session_key(first, private_key) == session_key
    assert decrypt_session_key(second, private_key) == session_key


def test_uses_oaep_sha256_mgf1_sha256(vehicle_keypair):
    """Interoperates with an independently built OAEP(SHA-256, MGF1-SHA-256)."""
    private_key, public_key = vehicle_keypair
    session_key = generate_session_key()

    assert private_key.decrypt(encrypt_session_key(session_key, public_key), _OAEP_SHA256) == session_key
    assert decrypt_session_key(public_key.encrypt(session_key, _OAEP_SHA256), private_key) == session_key


def test_recovered_key_works_with_aes_gcm(vehicle_keypair):
    private_key, public_key = vehicle_keypair
    session_key = generate_session_key()
    nonce, ciphertext, tag = encrypt_message(b"UNLOCK", session_key)

    recovered_key = decrypt_session_key(encrypt_session_key(session_key, public_key), private_key)

    assert decrypt_message(nonce, ciphertext, tag, recovered_key) == b"UNLOCK"


# --- Rejection of invalid inputs ---------------------------------------------

def test_wrong_private_key_rejected(vehicle_keypair, other_vehicle_keypair, owner_keypair):
    encrypted = encrypt_session_key(generate_session_key(), vehicle_keypair[1])

    with pytest.raises(SessionKeyRecoveryError):
        decrypt_session_key(encrypted, other_vehicle_keypair[0])
    with pytest.raises(SessionKeyRecoveryError):
        decrypt_session_key(encrypted, owner_keypair[0])


@pytest.mark.parametrize("index", [0, 128, -1])
def test_modified_encrypted_key_rejected(vehicle_keypair, index):
    private_key, public_key = vehicle_keypair
    encrypted = encrypt_session_key(generate_session_key(), public_key)

    with pytest.raises(SessionKeyRecoveryError):
        decrypt_session_key(flip_bit(encrypted, index), private_key)


def test_malformed_encrypted_key_rejected(vehicle_keypair):
    private_key, public_key = vehicle_keypair
    encrypted = encrypt_session_key(generate_session_key(), public_key)

    for malformed in (b"", encrypted[:-1], encrypted[:32], encrypted + b"\x00"):
        with pytest.raises(SessionKeyRecoveryError):
            decrypt_session_key(malformed, private_key)


def test_failure_message_is_generic(vehicle_keypair, other_vehicle_keypair):
    encrypted = encrypt_session_key(generate_session_key(), vehicle_keypair[1])

    with pytest.raises(SessionKeyRecoveryError) as excinfo:
        decrypt_session_key(encrypted, other_vehicle_keypair[0])

    assert str(excinfo.value) == "Session key recovery failed"
    assert excinfo.value.__cause__ is None


@pytest.mark.parametrize("length", [0, 16, 24, 31, 33, 64])
def test_invalid_session_key_length_rejected(vehicle_keypair, length):
    with pytest.raises(ValueError):
        encrypt_session_key(b"\x01" * length, vehicle_keypair[1])


def test_invalid_input_types_rejected(vehicle_keypair):
    private_key, public_key = vehicle_keypair
    session_key = generate_session_key()
    encrypted = encrypt_session_key(session_key, public_key)

    with pytest.raises(TypeError):
        encrypt_session_key("not bytes", public_key)
    with pytest.raises(TypeError):
        encrypt_session_key(bytearray(session_key), public_key)
    with pytest.raises(TypeError):
        encrypt_session_key(session_key, private_key)  # private key passed by mistake
    with pytest.raises(TypeError):
        decrypt_session_key(encrypted.hex(), private_key)
    with pytest.raises(TypeError):
        decrypt_session_key(encrypted, public_key)  # public key cannot decrypt


def test_weak_rsa_key_rejected():
    weak_public = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key()
    with pytest.raises(ValueError):
        encrypt_session_key(generate_session_key(), weak_public)


def test_weak_rsa_private_key_rejected():
    """Decryption refuses an undersized vehicle private key (local config error,
    so it is a plain ValueError, not a SessionKeyRecoveryError)."""
    weak_private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    encrypted = weak_private.public_key().encrypt(generate_session_key(), _OAEP_SHA256)

    with pytest.raises(ValueError, match="at least 2048 bits") as excinfo:
        decrypt_session_key(encrypted, weak_private)
    assert not isinstance(excinfo.value, SessionKeyRecoveryError)


def test_non_aes_key_plaintext_rejected(vehicle_keypair):
    """A valid OAEP ciphertext whose plaintext is not a 32-byte key is refused."""
    private_key, public_key = vehicle_keypair
    for wrong_plaintext in (b"\x02" * 16, b"\x03" * 48):
        encrypted = public_key.encrypt(wrong_plaintext, _OAEP_SHA256)
        with pytest.raises(SessionKeyRecoveryError):
            decrypt_session_key(encrypted, private_key)


def test_incompatible_padding_rejected(vehicle_keypair):
    """Keys wrapped with OAEP-SHA1 or PKCS#1 v1.5 are not accepted."""
    private_key, public_key = vehicle_keypair
    session_key = generate_session_key()
    oaep_sha1 = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA1()),
        algorithm=hashes.SHA1(),
        label=None,
    )

    for scheme in (oaep_sha1, padding.PKCS1v15()):
        with pytest.raises(SessionKeyRecoveryError):
            decrypt_session_key(public_key.encrypt(session_key, scheme), private_key)


# --- Integration with Members 1, 2 and 3 -------------------------------------

def owner_send(command: dict, owner_private_key, vehicle_public_key) -> tuple[dict, bytes]:
    """Owner app: sign (M2), pack + AES-GCM encrypt (M3), wrap key (M4)."""
    payload, signature = sign_command(command, owner_private_key)
    session_key = generate_session_key()
    nonce, ciphertext, tag = encrypt_message(pack_signed_command(payload, signature), session_key)
    packet = {
        "encrypted_session_key": encrypt_session_key(session_key, vehicle_public_key),
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag,
    }
    return packet, session_key  # session_key returned only so tests can inspect the packet


def vehicle_receive(packet: dict, vehicle_private_key, owner_public_key) -> tuple[dict, bytes]:
    """Vehicle: unwrap key (M4), decrypt (M3), verify signature (M2).

    Uses only the packet and the vehicle's own keys, so the AES key it uses is
    necessarily the one recovered by RSA-OAEP.
    """
    session_key = decrypt_session_key(packet["encrypted_session_key"], vehicle_private_key)
    inner = decrypt_message(packet["nonce"], packet["ciphertext"], packet["tag"], session_key)
    payload, signature = unpack_signed_command(inner)
    verify_payload(payload, signature, owner_public_key)
    return payload, session_key


def test_full_command_path(owner_keypair, vehicle_keypair):
    owner_private, owner_public = owner_keypair
    vehicle_private, vehicle_public = vehicle_keypair
    command = create_command("CAR_001", "UNLOCK", 1, "2026-11-20T13:00:00Z")

    packet, sender_session_key = owner_send(command, owner_private, vehicle_public)
    payload, recovered_key = vehicle_receive(packet, vehicle_private, owner_public)

    assert payload == serialize_command(command)
    assert recovered_key == sender_session_key


def test_packet_does_not_expose_secrets(owner_keypair, vehicle_keypair):
    command = create_command("CAR_001", "START", 2, "2026-11-20T13:00:00Z")
    packet, session_key = owner_send(command, owner_keypair[0], vehicle_keypair[1])

    assert set(packet) == {"encrypted_session_key", "nonce", "ciphertext", "tag"}
    for value in packet.values():
        assert isinstance(value, bytes)
        assert session_key not in value
        assert b"START" not in value  # command is not visible in the clear


def test_wrong_vehicle_cannot_process_command(owner_keypair, vehicle_keypair, other_vehicle_keypair):
    command = create_command("CAR_001", "UNLOCK", 3, "2026-11-20T13:00:00Z")
    packet, _ = owner_send(command, owner_keypair[0], vehicle_keypair[1])

    with pytest.raises(SessionKeyRecoveryError):
        vehicle_receive(packet, other_vehicle_keypair[0], owner_keypair[1])


def test_corrupted_encrypted_key_stops_processing(owner_keypair, vehicle_keypair):
    command = create_command("CAR_001", "UNLOCK", 4, "2026-11-20T13:00:00Z")
    packet, _ = owner_send(command, owner_keypair[0], vehicle_keypair[1])
    packet["encrypted_session_key"] = flip_bit(packet["encrypted_session_key"], 10)

    with pytest.raises(SessionKeyRecoveryError):
        vehicle_receive(packet, vehicle_keypair[0], owner_keypair[1])


def test_forged_signature_still_rejected_after_key_recovery(owner_keypair, vehicle_keypair):
    """RSA-OAEP does not authenticate the sender: anyone can wrap a key for the
    vehicle. The owner signature check (Member 2) must still reject a forgery."""
    attacker_private, _ = generate_vehicle_keypair()
    command = create_command("CAR_001", "UNLOCK", 5, "2026-11-20T13:00:00Z")
    packet, _ = owner_send(command, attacker_private, vehicle_keypair[1])

    with pytest.raises(InvalidSignature):
        vehicle_receive(packet, vehicle_keypair[0], owner_keypair[1])


# --- Compatibility check for Member 5 (vehicle response path) -----------------

def test_vehicle_response_with_recovered_key(owner_keypair, vehicle_keypair):
    """The vehicle key pair works with Member 2's signing API, and the recovered
    session key encrypts a response that the owner can decrypt (new nonce)."""
    vehicle_private, vehicle_public = vehicle_keypair
    command = create_command("CAR_001", "LOCK", 6, "2026-11-20T13:00:00Z")
    packet, owner_session_key = owner_send(command, owner_keypair[0], vehicle_public)
    _, recovered_key = vehicle_receive(packet, vehicle_private, owner_keypair[1])

    response = b'{"sequence_number":6,"status":"OK"}'
    response_signature = sign_payload(response, vehicle_private)
    nonce, ciphertext, tag = encrypt_message(
        pack_signed_command(response, response_signature), recovered_key
    )
    assert nonce != packet["nonce"]

    payload, signature = unpack_signed_command(
        decrypt_message(nonce, ciphertext, tag, owner_session_key)
    )
    assert payload == response
    verify_payload(payload, signature, vehicle_public)

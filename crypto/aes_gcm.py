"""AES-256-GCM encryption for AutoKey."""

import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32  # AES-256
NONCE_SIZE = 12  # 96-bit nonce, the size recommended by NIST SP 800-38D
TAG_SIZE = 16 

"""
A format for reading and writing the command length. 
The project packs the command and its signature together. 
The first four bytes store the command's length in bytes, 
so the receiver knows where the signature begins when it unpacks the data.
"""
_LENGTH_PREFIX = struct.Struct(">I") 


def _check_bytes(name: str, value, size: int | None = None) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    if size is not None and len(value) != size:
        raise ValueError(f"{name} must be exactly {size} bytes")


def generate_session_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt_message(
    plaintext: bytes,
    session_key: bytes,
    associated_data: bytes | None = None,   # Associated data could be vehicle ID, timestamp, or other auxilliary info.
                                            # Optional
) -> tuple[bytes, bytes, bytes]:
    """Encrypt plaintext (command + signature) with AES-256-GCM.
    Returns (nonce, ciphertext, tag).
    """
    _check_bytes("Session key", session_key, KEY_SIZE)

    nonce = os.urandom(NONCE_SIZE)
    sealed = AESGCM(session_key).encrypt(nonce, plaintext, associated_data)

    return nonce, sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]


def decrypt_message(
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    session_key: bytes,
    associated_data: bytes | None = None, 
) -> bytes:
    """Verify the authentication tag, then decrypt.
    """
    _check_bytes("Session key", session_key, KEY_SIZE)
    _check_bytes("Nonce", nonce, NONCE_SIZE)
    _check_bytes("Tag", tag, TAG_SIZE)

    return AESGCM(session_key).decrypt(nonce, ciphertext + tag, associated_data)


def pack_signed_command(payload: bytes, signature: bytes) -> bytes:
    """Combine a command payload and its RSA signature into one plaintext.
    Format: 4-byte big-endian payload length || payload || signature.
    """
    _check_bytes("Payload", payload)
    _check_bytes("Signature", signature)
    if not payload or not signature:
        raise ValueError("Payload and signature must not be empty")

    return _LENGTH_PREFIX.pack(len(payload)) + payload + signature


def unpack_signed_command(data: bytes) -> tuple[bytes, bytes]:
    """Split a plaintext into payload and signature."""
    _check_bytes("Signed command", data)

    (payload_length,) = _LENGTH_PREFIX.unpack_from(data)
    start = _LENGTH_PREFIX.size
    payload = data[start : start + payload_length]
    signature = data[start + payload_length :]

    if not payload or not signature:
        raise ValueError("Malformed signed command")

    return payload, signature

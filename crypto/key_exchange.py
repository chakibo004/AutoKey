"""RSA-OAEP session key exchange for AutoKey.

The owner app wraps the AES-256 session key (see crypto/aes_gcm.py) with the
vehicle's RSA public key; only the vehicle's RSA private key can unwrap it.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from crypto.aes_gcm import KEY_SIZE

VEHICLE_KEY_SIZE = 2048  # bits, same as the owner key in crypto/signatures.py
PUBLIC_EXPONENT = 65537

# RSA-OAEP with SHA-256 and MGF1-SHA-256 (RFC 8017, RSAES-OAEP).
# Encryption and decryption must use exactly the same parameters.
_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class SessionKeyRecoveryError(ValueError):
    """The vehicle could not recover a valid AES-256 session key."""


def generate_vehicle_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate the vehicle's RSA key pair. Returns (private_key, public_key)."""
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT, key_size=VEHICLE_KEY_SIZE
    )
    return private_key, private_key.public_key()


def encrypt_session_key(session_key: bytes, vehicle_public_key: rsa.RSAPublicKey) -> bytes:
    """Wrap a 32-byte AES-256 session key with the vehicle's RSA public key (OAEP).

    Returns the encrypted session key (same length as the RSA modulus, 256 bytes
    for a 2048-bit key). OAEP is randomized, so each call gives a new ciphertext.
    """
    if not isinstance(session_key, bytes):
        raise TypeError("Session key must be bytes")
    if len(session_key) != KEY_SIZE:
        raise ValueError(f"Session key must be exactly {KEY_SIZE} bytes")
    if not isinstance(vehicle_public_key, rsa.RSAPublicKey):
        raise TypeError("Vehicle public key must be an RSA public key")
    if vehicle_public_key.key_size < VEHICLE_KEY_SIZE:
        raise ValueError(f"Vehicle RSA key must be at least {VEHICLE_KEY_SIZE} bits")

    return vehicle_public_key.encrypt(session_key, _OAEP)


def decrypt_session_key(encrypted_session_key: bytes, vehicle_private_key: rsa.RSAPrivateKey) -> bytes:
    """Recover the AES-256 session key with the vehicle's RSA private key (OAEP).

    Raises SessionKeyRecoveryError if the ciphertext is malformed, modified,
    encrypted for another key, or does not contain a 32-byte key. The error
    message is deliberately generic so it reveals nothing about why it failed.
    """
    if not isinstance(encrypted_session_key, bytes):
        raise TypeError("Encrypted session key must be bytes")
    if not isinstance(vehicle_private_key, rsa.RSAPrivateKey):
        raise TypeError("Vehicle private key must be an RSA private key")
    if vehicle_private_key.key_size < VEHICLE_KEY_SIZE:
        raise ValueError(f"Vehicle RSA key must be at least {VEHICLE_KEY_SIZE} bits")

    try:
        session_key = vehicle_private_key.decrypt(encrypted_session_key, _OAEP)
    except ValueError:
        raise SessionKeyRecoveryError("Session key recovery failed") from None

    if len(session_key) != KEY_SIZE:
        raise SessionKeyRecoveryError("Session key recovery failed")

    return session_key

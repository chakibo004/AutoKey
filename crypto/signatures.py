from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes, PublicKeyTypes

from sender.command import serialize_command

_PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


def generate_owner_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key


def save_private_key_pem(path, private_key: PrivateKeyTypes) -> None:
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    Path(path).write_bytes(pem)


def load_private_key_pem(path) -> PrivateKeyTypes:
    data = Path(path).read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("Expected RSA private key")
    return key


def save_public_key_pem(path, public_key: PublicKeyTypes) -> None:
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    Path(path).write_bytes(pem)


def load_public_key_pem(path) -> PublicKeyTypes:
    data = Path(path).read_bytes()
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("Expected RSA public key")
    return key


def sign_payload(payload: bytes, private_key: PrivateKeyTypes) -> bytes:
    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")
    if len(payload) == 0:
        raise ValueError("Payload must not be empty")

    return private_key.sign(payload, _PSS, hashes.SHA256())


def verify_payload(payload: bytes, signature: bytes, public_key: PublicKeyTypes) -> None:
    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")
    if not isinstance(signature, bytes):
        raise TypeError("Signature must be bytes")
    if len(payload) == 0:
        raise ValueError("Payload must not be empty")
    if len(signature) == 0:
        raise ValueError("Signature must not be empty")

    public_key.verify(signature, payload, _PSS, hashes.SHA256())


def sign_command(command: dict, private_key: PrivateKeyTypes) -> tuple[bytes, bytes]:
    payload = serialize_command(command)
    return payload, sign_payload(payload, private_key)
import datetime
import json

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from crypto.hashing import hash_command
from crypto.signatures import sign_payload, verify_payload

CA_CN = "AutoKey Root CA"


class CertificateError(ValueError):
    """A received certificate failed verification."""


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def generate_ca(days: int = 3650):
    """Create the manufacturer root: a self-signed CA certificate + key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = _name(CA_CN)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def issue_certificate(sign_key, issuer_cert, public_key, common_name: str, days: int = 365):
    """Sign a leaf certificate for `public_key` with the given CA (or self-signed)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = _name(common_name)
    issuer = issuer_cert.subject if issuer_cert is not None else subject
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(sign_key, hashes.SHA256())
    )


def save_cert_pem(path, cert) -> None:
    with open(path, "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))


def load_cert_pem(path) -> x509.Certificate:
    with open(path, "rb") as handle:
        return x509.load_pem_x509_certificate(handle.read())


def cert_pem_text(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def common_name(cert) -> str:
    values = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return values[0].value if values else ""


def load_cert_from_text(text: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(text.encode("ascii"))


def verify_certificate(cert_or_text, ca_cert, expected_cn: str):
    """Verify a certificate against the CA and the expected identity.

    `cert_or_text` may be an x509.Certificate, PEM bytes, or PEM text.
    Returns the verified public key, or raises CertificateError explaining why.
    """
    cert = cert_or_text
    if isinstance(cert, str):
        cert = cert.encode("ascii")
    if isinstance(cert, bytes):
        cert = x509.load_pem_x509_certificate(cert)
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except InvalidSignature:
        raise CertificateError(
            "certificate was NOT signed by AutoKey Root CA -- impostor key rejected"
        ) from None

    now = datetime.datetime.now(datetime.timezone.utc)
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        raise CertificateError("certificate is outside its validity window")

    actual = common_name(cert)
    if actual != expected_cn:
        raise CertificateError(
            f"certificate is valid but belongs to '{actual}', expected '{expected_cn}'"
        )
    return cert.public_key()


class PolicyError(ValueError):
    """The CA refused to issue a certificate."""


def make_csr(private_key, requested_cn: str):
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(_name(requested_cn))
        .sign(private_key, hashes.SHA256())
    )


def load_registry(path) -> dict:
    with open(path) as handle:
        return json.load(handle)


def key_fingerprint(public_key) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hash_command(der)


def make_account_request(csr, account_private_key) -> bytes:
    return sign_payload(csr.public_bytes(serialization.Encoding.DER), account_private_key)


def verify_account_signature(csr, account_signature: bytes, account_public_key) -> bool:
    payload = csr.public_bytes(serialization.Encoding.DER)
    try:
        verify_payload(payload, account_signature, account_public_key)
    except InvalidSignature:
        return False
    return True


def _account_public_from_entry(entry):
    pem = entry.get("account_public_key")
    if pem is None:
        return None
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, rsa.RSAPublicKey):
        raise PolicyError("account key in registry is not RSA")
    return key


def request_certificate(
    ca_key,
    ca_cert,
    csr,
    vin: str,
    account: str,
    kind: str,
    registry_path,
    account_signature: bytes | None = None,
):
    if not csr.is_signature_valid:
        raise PolicyError("CSR signature invalid: the requester does not control that key")
    entry = load_registry(registry_path).get(vin)
    if entry is None:
        raise PolicyError(f"VIN '{vin}' is not registered with the manufacturer")
    if entry.get("account") != account:
        raise PolicyError(f"VIN '{vin}' is registered to another account")
    if kind == "owner":
        account_public = _account_public_from_entry(entry)
        if account_public is None:
            raise PolicyError("no account key enrolled for this account")
        if account_signature is None:
            raise PolicyError("request is not signed by the account owner")
        if not verify_account_signature(csr, account_signature, account_public):
            raise PolicyError("request is not signed by the account owner")
    if kind == "vehicle":
        recorded = entry.get("vehicle_key_fingerprint")
        if recorded and key_fingerprint(csr.public_key()) != recorded:
            raise PolicyError("key does not match the factory record for this VIN")
    return issue_certificate(ca_key, ca_cert, csr.public_key(), f"AutoKey {kind.title()} {vin}")
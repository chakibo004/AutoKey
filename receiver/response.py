"""
receiver/response.py  -  Member 5 (Faiyaj)

After the vehicle accepts a command, it sends a RESPONSE back to the owner's
app (for example "UNLOCK done"). The response is protected like a command:

1. create_response()  - build the response. It echoes the command's
                         sequence_number so the app knows which command
                         this answer belongs to.
2. protect_response() - sign it with the VEHICLE's private key (RSA-PSS),
                         pack response + signature, then encrypt with the
                         SAME AES session key and a NEW nonce (AES-256-GCM).
3. open_response()    - owner's app side: decrypt, check the tag, verify
                         the vehicle's signature, check the sequence_number.

Reused teammate functions (not re-implemented):
  Member 2: sign_payload(), verify_payload()            crypto/signatures.py
  Member 3: encrypt_message(), decrypt_message(),
            pack_signed_command(), unpack_signed_command() crypto/aes_gcm.py

Note: Member 1's serialize_command() only accepts the four command fields,
so responses are serialized here with the same rules (sorted keys, no spaces).
"""

import json
from datetime import datetime, timezone

from crypto.signatures import sign_payload, verify_payload
from crypto.aes_gcm import (
    encrypt_message, decrypt_message, pack_signed_command, unpack_signed_command,
)

# Associated data (authenticated but not encrypted). It labels the message as a
# RESPONSE, so an encrypted response can never be accepted as a command.
RESPONSE_AAD = b"AUTOKEY-RESPONSE-v1"

ALLOWED_STATUS = {"SUCCESS", "REJECTED", "FAILED"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def create_response(command: dict, status: str = "SUCCESS", details: str = "") -> dict:
    """Build the vehicle's answer to a command."""
    if status not in ALLOWED_STATUS:
        raise ValueError("Invalid response status")
    return {
        "type": "RESPONSE",
        "vehicle_id": command["vehicle_id"],
        "command": command["command"],
        "sequence_number": command["sequence_number"],   # links answer to command
        "status": status,
        "details": details,
        "timestamp": _now_iso(),
    }


def serialize_response(response: dict) -> bytes:
    """Consistent JSON bytes (same rules as Member 1's serialize_command)."""
    if not isinstance(response, dict):
        raise TypeError("Response must be a dictionary")
    return json.dumps(response, sort_keys=True, separators=(",", ":")).encode("utf-8")


def protect_response(response: dict, vehicle_private_key, session_key: bytes):
    """
    Sign the response with the vehicle's private key, then encrypt it with the
    existing session key. encrypt_message() makes a NEW random nonce each call.
    Returns (nonce, ciphertext, tag).
    """
    payload = serialize_response(response)
    signature = sign_payload(payload, vehicle_private_key)
    plaintext = pack_signed_command(payload, signature)
    return encrypt_message(plaintext, session_key, RESPONSE_AAD)


def open_response(nonce: bytes, ciphertext: bytes, tag: bytes,
                  vehicle_public_key, session_key: bytes,
                  expected_sequence_number=None) -> dict:
    """
    Owner's app side. Returns the response dict, or raises:
      cryptography.exceptions.InvalidTag       - ciphertext/tag was changed
      cryptography.exceptions.InvalidSignature - not signed by this vehicle
      ValueError                               - wrong sequence_number
    """
    plaintext = decrypt_message(nonce, ciphertext, tag, session_key, RESPONSE_AAD)
    payload, signature = unpack_signed_command(plaintext)
    verify_payload(payload, signature, vehicle_public_key)
    response = json.loads(payload.decode("utf-8"))

    if expected_sequence_number is not None and \
            response.get("sequence_number") != expected_sequence_number:
        raise ValueError("Response does not match the command's sequence number")
    return response

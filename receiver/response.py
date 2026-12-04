"""Signed and encrypted vehicle response for AutoKey (Member 5).

The vehicle signs its response (RSA-PSS) and encrypts it with the same
AES-256-GCM session key and a new nonce.
"""

import json
from datetime import datetime, timezone

from crypto.signatures import sign_payload, verify_payload
from crypto.aes_gcm import (
    encrypt_message, decrypt_message, pack_signed_command, unpack_signed_command,
)

# Associated data that marks the message as a response, not a command.
RESPONSE_AAD = b"AUTOKEY-RESPONSE-v1"
ALLOWED_STATUS = {"SUCCESS", "REJECTED", "FAILED"}


def create_response(command, status="SUCCESS", details=""):
    if status not in ALLOWED_STATUS:
        raise ValueError("Invalid response status")
    return {
        "type": "RESPONSE",
        "vehicle_id": command["vehicle_id"],
        "command": command["command"],
        "sequence_number": command["sequence_number"],
        "status": status,
        "details": details,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def serialize_response(response):
    return json.dumps(response, sort_keys=True, separators=(",", ":")).encode("utf-8")


def protect_response(response, vehicle_private_key, session_key):
    """Return (nonce, ciphertext, tag)."""
    payload = serialize_response(response)
    signature = sign_payload(payload, vehicle_private_key)
    plaintext = pack_signed_command(payload, signature)
    return encrypt_message(plaintext, session_key, RESPONSE_AAD)


def open_response(nonce, ciphertext, tag, vehicle_public_key, session_key,
                  expected_sequence_number=None):
    """Decrypt and verify a response on the owner's side."""
    plaintext = decrypt_message(nonce, ciphertext, tag, session_key, RESPONSE_AAD)
    payload, signature = unpack_signed_command(plaintext)
    verify_payload(payload, signature, vehicle_public_key)
    response = json.loads(payload.decode("utf-8"))

    if expected_sequence_number is not None and \
            response.get("sequence_number") != expected_sequence_number:
        raise ValueError("Response does not match the command's sequence number")
    return response

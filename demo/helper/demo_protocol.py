"""Shared packet format for the phone process and the vehicle process.

One JSON object per line. Binary fields are base64.
"""

import base64
import json

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization

from crypto.aes_gcm import decrypt_message, unpack_signed_command
from crypto.key_exchange import decrypt_session_key
from crypto.signatures import verify_payload
from receiver.response import create_response, protect_response
from security.replay_protection import accept_command

PACKET_FIELDS = ("encrypted_session_key", "nonce", "ciphertext", "tag")


def b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64_decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def encode_packet(packet: dict) -> dict:
    return {field: b64_encode(packet[field]) for field in PACKET_FIELDS}


def decode_packet(message: dict) -> dict:
    missing = [field for field in PACKET_FIELDS if field not in message]
    if missing:
        raise ValueError(f"packet is missing {', '.join(missing)}")
    return {field: b64_decode(message[field]) for field in PACKET_FIELDS}


def dumps_line(message: dict) -> bytes:
    return (json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8")


def public_key_pem_text(public_key) -> str:
    """Serialize a public key to PEM text so it can travel inside a JSON line."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def public_key_from_pem_text(text: str):
    """Rebuild a public key object from PEM text received over the wire."""
    return serialization.load_pem_public_key(text.encode("ascii"))


def make_pairing_message(public_key, role: str, certificate_pem: str | None = None) -> dict:
    """The first message on a fresh connection: here is my public key.

    With PKI enabled the key travels inside a CA-signed certificate, which the
    receiver verifies before trusting anything.
    """
    message = {"type": "PAIRING", "role": role, "public_key_pem": public_key_pem_text(public_key)}
    if certificate_pem is not None:
        message["certificate_pem"] = certificate_pem
    return message


def is_pairing_message(message: dict) -> bool:
    return isinstance(message, dict) and message.get("type") == "PAIRING"


def _wire_row(name: str, size: int, detail: str) -> str:
    return f"{name:<22} {size:>4} B   {detail}"


def print_resolution(packet: dict | None, result: dict, plaintext=None, signature=None) -> None:
    """Show what each side actually put on the wire, and what is sealed inside."""
    from helper.demo_view import panel

    if plaintext is None and result.get("plaintext"):
        plaintext = result["plaintext"]
    if signature is None and result.get("signature"):
        signature = bytes.fromhex(result["signature"])
    if isinstance(plaintext, bytes):
        plaintext_text = plaintext.decode()
    else:
        plaintext_text = plaintext
    if isinstance(signature, str):
        signature = bytes.fromhex(signature)

    command_line = "command                  hidden"
    if plaintext_text:
        try:
            command = json.loads(plaintext_text)
            command_line = (
                f"command                  {command['command']} #{command['sequence_number']}"
                f"  {command['vehicle_id']}"
            )
        except (json.JSONDecodeError, KeyError, TypeError):
            command_line = "command                  present"

    blocks: list[tuple] = [("text", "PHONE  →  CAR"), ("gap",)]
    if packet is None:
        blocks.append(("text", "No request was read."))
    else:
        blocks.extend(
            [
                ("text", "Sent: encrypted session key, nonce, ciphertext, tag"),
                ("text", _wire_row(
                    "encrypted_session_key",
                    len(packet["encrypted_session_key"]),
                    "RSA-OAEP, vehicle public key",
                )),
                ("text", _wire_row("nonce", len(packet["nonce"]), "AES-GCM nonce")),
                ("text", _wire_row(
                    "ciphertext",
                    len(packet["ciphertext"]),
                    "command + owner signature",
                )),
                ("text", _wire_row("tag", len(packet["tag"]), "AES-GCM tag")),
                ("gap",),
            ]
        )
        if result.get("step_failed") == "gcm" and plaintext_text is None and signature is None:
            blocks.append(("text", "That ciphertext did not decrypt."))
        else:
            if result.get("step_failed") == "gcm":
                blocks.append(("text", "Ciphertext was changed. The phone had sealed:"))
            else:
                blocks.append(("text", "Sealed in the ciphertext"))
            blocks.append(("text", command_line))
            if signature is not None:
                blocks.append((
                    "text",
                    _wire_row("owner signature", len(signature), "RSA-PSS, owner private key"),
                ))
            else:
                blocks.append(("text", "owner signature          hidden"))

    blocks.extend([("gap",), ("text", "CAR  →  PHONE"), ("gap",)])
    reply = result.get("reply")
    if reply:
        nonce = b64_decode(reply["nonce"])
        ciphertext = b64_decode(reply["ciphertext"])
        tag = b64_decode(reply["tag"])
        blocks.extend(
            [
                ("text", "Sent: nonce, ciphertext, tag"),
                ("text", "Also in that JSON: accepted, command, sequence, reason"),
                ("text", _wire_row("nonce", len(nonce), "new AES-GCM nonce")),
                ("text", _wire_row(
                    "ciphertext",
                    len(ciphertext),
                    "response + vehicle signature",
                )),
                ("text", _wire_row("tag", len(tag), "AES-GCM tag")),
                ("gap",),
                ("text", "Sealed in the ciphertext"),
                ("text", f"response                 SUCCESS  {result.get('command')} #{result.get('sequence')}"),
                ("text", _wire_row("vehicle signature", 256, "RSA-PSS, vehicle private key")),
            ]
        )
    else:
        blocks.extend(
            [
                ("text", "Sent: status only. No signature and no ciphertext."),
                ("text", f"accepted                 {result.get('accepted')}"),
                ("text", f"step_failed              {result.get('step_failed', '')}"),
                ("text", f"reason                   {result.get('reason', '')}"),
                ("text", f"last_sequence            {result.get('last_sequence')}"),
            ]
        )
    panel("RESOLUTION", blocks)


def process_command(packet: dict, vehicle_private, owner_public, store, vehicle_id: str) -> dict:
    """Run the vehicle side on one packet. Returns a result the car can send back."""
    last = store.get_last(vehicle_id)
    try:
        session_key = decrypt_session_key(packet["encrypted_session_key"], vehicle_private)
        inner = decrypt_message(
            packet["nonce"], packet["ciphertext"], packet["tag"], session_key
        )
        payload, signature = unpack_signed_command(inner)
        verify_payload(payload, signature, owner_public)
    except InvalidTag:
        return {
            "accepted": False,
            "step_failed": "gcm",
            "reason": "The GCM tag failed, so the ciphertext was modified.",
            "last_sequence": last,
        }
    except InvalidSignature:
        return {
            "accepted": False,
            "step_failed": "signature",
            "reason": "The owner signature does not match this command.",
            "last_sequence": last,
        }
    except Exception as error:
        return {
            "accepted": False,
            "step_failed": "unwrap",
            "reason": str(error),
            "last_sequence": last,
        }

    command = json.loads(payload.decode("utf-8"))
    sequence = command["sequence_number"]
    ok, reason = accept_command(store, command)
    result = {
        "accepted": ok,
        "command": command["command"],
        "sequence": sequence,
        "timestamp": command["timestamp"],
        "previous_sequence": last,
        "last_sequence": store.get_last(vehicle_id),
        "reason": reason,
        "plaintext": payload.decode("utf-8"),
        "signature": signature.hex(),
        "session_key": session_key.hex(),
    }
    if not ok:
        result["step_failed"] = "replay"
        return result

    response = create_response(command, status="SUCCESS", details="doors updated")
    nonce, ciphertext, tag = protect_response(response, vehicle_private, session_key)
    result["reply"] = {
        "nonce": b64_encode(nonce),
        "ciphertext": b64_encode(ciphertext),
        "tag": b64_encode(tag),
    }
    return result

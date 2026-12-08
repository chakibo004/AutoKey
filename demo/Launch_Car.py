#!/usr/bin/env python3
"""Vehicle side of the live demo. Listens on TCP and answers one command per line.

Example, on the car machine:
    python demo/Launch_Car.py --host 0.0.0.0 --port 5000
"""

import argparse
import hashlib
import json
import socket
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cryptography.hazmat.primitives import serialization

from crypto.key_exchange import generate_vehicle_keypair
from crypto.signatures import (
    load_private_key_pem,
    save_private_key_pem,
    save_public_key_pem,
)
from helper.demo_protocol import (
    decode_packet,
    dumps_line,
    is_pairing_message,
    make_pairing_message,
    print_resolution,
    process_command,
    public_key_from_pem_text,
)
from helper.demo_view import banner, panel, status
from helper.events import emit
from helper.pki import (
    CA_CN,
    CertificateError,
    cert_pem_text,
    common_name,
    load_cert_from_text,
    load_cert_pem,
    verify_certificate,
)
from security.replay_protection import ReplayStore

VEHICLE_ID = "CAR_001"
KEYS = _REPO_ROOT / "keys"


def _fingerprint(public_key) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()[:32]


def _public_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode().rstrip()


def _show_keys(vehicle_private, pki: bool, vehicle_cert) -> None:
    vehicle_public = vehicle_private.public_key()
    if pki and vehicle_cert is not None:
        identity = f"   Certificate CN = '{common_name(vehicle_cert)}', signed by '{CA_CN}'."
        cert_line = ("text", identity)
    else:
        cert_line = ("text", "   NO CERTIFICATE (--no-pki): the phone must trust this key blindly.")
    panel(
        "STEP 1  ·  KEYS ON THE CAR",
        [
            ("text", "1  Vehicle RSA-2048 key pair"),
            ("text", "   Private key stays here: keys/vehicle/vehicle_private.pem"),
            ("text", "   Used to DECRYPT the session key and to SIGN the reply."),
            ("text", f"   Public fingerprint { _fingerprint(vehicle_public) }"),
            ("text", _public_pem(vehicle_public)),
            cert_line,
            ("text", ""),
            ("text", "2  Owner identity"),
            ("text", "   NOT on disk. It arrives over the connection during pairing."),
            (
                "text",
                "   PKI ON: the owner key must arrive inside a valid CA certificate."
                if pki
                else "   PKI OFF: this car pins whatever public key the phone sends (TOFU).",
            ),
        ],
    )


def _show_paired_owner(owner_public, verified_cn: str | None) -> None:
    if verified_cn is not None:
        headline = f"Certificate VERIFIED: CN='{verified_cn}', signed by '{CA_CN}'."
    else:
        headline = "NO CERTIFICATE (--no-pki): the owner key is pinned WITHOUT proof of identity."
    panel(
        "PAIRING  ·  OWNER PUBLIC KEY RECEIVED",
        [
            ("text", "The phone sent its owner credentials over this connection."),
            ("text", headline),
            ("text", f"Fingerprint { _fingerprint(owner_public) }"),
            ("text", "Pinned for this session: command signatures are verified against it."),
            ("text", _public_pem(owner_public)),
        ],
    )


def _print_request(raw: str, address) -> None:
    panel(
        f"RECEIVED OVER TCP  ·  {address[0]}:{address[1]}",
        [
            ("text", "This is the exact request. The command is inside the ciphertext."),
            ("text", json.dumps(json.loads(raw), indent=2)),
        ],
    )


def _print_opened(result: dict) -> None:
    if "plaintext" not in result:
        return
    panel(
        "CAR  ·  decrypted",
        [
            ("text", "Plaintext"),
            ("text", json.dumps(json.loads(result["plaintext"]), indent=2)),
            ("hex", "Signature", bytes.fromhex(result["signature"])),
            ("hex", "Session key", bytes.fromhex(result["session_key"])),
        ],
    )


def _checks(lines: list[str], accepted: bool) -> None:
    title = "STEPS  ·  DECRYPTION  ·  ACCEPTED" if accepted else "STEPS  ·  DECRYPTION  ·  REJECTED"
    panel(title, [("text", "\n".join(lines))])


def _print_result(address, result: dict) -> None:
    _print_opened(result)
    if result.get("step_failed") == "gcm":
        _checks(
            [
                "1  Decrypt the wrapped session key with the VEHICLE PRIVATE key.",
                "2  AES-GCM tag failed. The ciphertext was changed, so decryption stops.",
                result["reason"],
            ],
            False,
        )
        return
    if result.get("step_failed") == "signature":
        _checks(
            [
                "1  Unwrap AES key     ok",
                "2  Decrypt            ok",
                "3  Owner signature    fail",
                result["reason"],
            ],
            False,
        )
        return
    if result.get("step_failed") == "unwrap":
        _checks(["1  Unwrap AES key     fail", result["reason"]], False)
        return

    sequence = result["sequence"]
    previous = result["previous_sequence"]
    lines = [
        "1  Decrypt the wrapped session key with the VEHICLE PRIVATE key (RSA-OAEP).",
        f"   Session key {result['session_key']}",
        "2  Decrypt the ciphertext with that session key (AES-256-GCM). Tag checked.",
        f"   Plaintext {result['plaintext']}",
        "3  Verify the signature with the OWNER PUBLIC key (RSA-PSS).",
        f"   Signature {result['signature'][:64]}...",
        f"   Command {result['command']} #{sequence} at {result['timestamp']}",
    ]
    if result["accepted"]:
        lines.append(f"4  Replay check passed. {sequence} is newer than {previous}.")
        lines.append(f"   {result['command']} executed. Remembered sequence is {result['last_sequence']}.")
        lines.append("5  Sign the reply with the VEHICLE PRIVATE key.")
        lines.append("6  Encrypt the reply with the same session key and a new nonce.")
        lines.append("   That reply is sent back to the phone.")
        _checks(lines, True)
        return

    lines.append("4  Replay check failed.")
    lines.append(result["reason"])
    if result["reason"] == "replayed or old sequence number":
        lines.append(f"Already accepted {previous}. This copy is sequence {sequence}.")
        lines.append("The signature is still valid. The counter stops a second unlock.")
    elif result["reason"] == "expired or invalid timestamp":
        lines.append("The signature is real, but the command is outside the 30-second window.")
    lines.append(f"Door does not move. Last sequence stays {result['last_sequence']}.")
    _checks(lines, False)


def ensure_vehicle_material(pki: bool):
    (KEYS / "vehicle").mkdir(parents=True, exist_ok=True)
    key_path = KEYS / "vehicle" / "vehicle_private.pem"
    cert_path = KEYS / "vehicle" / "vehicle_cert.pem"
    if pki:
        if not key_path.exists() or not cert_path.exists():
            print("Vehicle identity missing — run demo/generate_ca.py")
            print("Or start with --no-pki to run the vulnerable baseline.")
            sys.exit(1)
        return load_private_key_pem(key_path)
    if not key_path.exists():
        vehicle_private, vehicle_public = generate_vehicle_keypair()
        save_private_key_pem(key_path, vehicle_private)
        save_public_key_pem(KEYS / "vehicle" / "vehicle_public.pem", vehicle_public)
        banner("CAR", "First run: generated the vehicle key pair on THIS device (keys/vehicle/).")
    return load_private_key_pem(key_path)


def serve(host: str, port: int, pki: bool = True) -> None:
    vehicle_private = load_private_key_pem(KEYS / "vehicle" / "vehicle_private.pem")
    vehicle_public = vehicle_private.public_key()
    vehicle_cert = None
    ca_cert = None
    if pki:
        vehicle_cert = load_cert_pem(KEYS / "vehicle" / "vehicle_cert.pem")
        ca_cert = load_cert_pem(KEYS / "ca" / "ca_cert.pem")
    _show_keys(vehicle_private, pki, vehicle_cert)
    store = ReplayStore()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen()
        mode = "PKI: certificates verified at pairing" if pki else "NO PKI: bare-key pairing (TOFU)"
        banner(f"CAR  {VEHICLE_ID}", f"Listening on {host}:{port}. {mode}.")
        emit("car_listening", pki=pki, port=port, fingerprint=_fingerprint(vehicle_public))
        while True:
            connection, address = server.accept()
            with connection:
                banner("CAR", f"Phone connected from {address[0]}:{address[1]}")
                # Pairing, step 1: the car sends ITS credentials over the wire.
                greeting = make_pairing_message(
                    vehicle_public, "vehicle",
                    cert_pem_text(vehicle_cert) if pki else None,
                )
                connection.sendall(dumps_line(greeting))
                banner("CAR", "Pairing: vehicle credentials sent. Waiting for the owner key.")
                owner_public = None
                buffer = b""
                while True:
                    chunk = connection.recv(4096)
                    if not chunk:
                        print(f"Phone {address[0]}:{address[1]} disconnected.")
                        break
                    buffer += chunk
                    while b"\n" in buffer:
                        line, buffer = buffer.split(b"\n", 1)
                        if not line.strip():
                            continue
                        try:
                            incoming = json.loads(line.decode("utf-8"))
                        except json.JSONDecodeError as error:
                            result = {
                                "accepted": False,
                                "step_failed": "unwrap",
                                "reason": f"Could not read the packet: {error}",
                                "last_sequence": store.get_last(VEHICLE_ID),
                            }
                            _print_result(address, result)
                            print_resolution(None, result)
                            _emit_result(result)
                            connection.sendall(dumps_line(result))
                            continue
                        if is_pairing_message(incoming):
                            if pki:
                                cert_pem = incoming.get("certificate_pem")
                                if not cert_pem:
                                    _reject_pairing(connection, "PKI mode: a certificate is required.")
                                    break
                                try:
                                    cert = load_cert_from_text(cert_pem)
                                    owner_public = verify_certificate(
                                        cert, ca_cert, f"AutoKey Owner {VEHICLE_ID}"
                                    )
                                except CertificateError as reason:
                                    _reject_pairing(connection, str(reason))
                                    break
                                _show_paired_owner(owner_public, common_name(cert))
                                emit("car_paired", verified_cn=common_name(cert),
                                     fingerprint=_fingerprint(owner_public))
                            else:
                                owner_public = public_key_from_pem_text(incoming["public_key_pem"])
                                _show_paired_owner(owner_public, None)
                                emit("car_paired", verified_cn=None,
                                     fingerprint=_fingerprint(owner_public))
                            continue
                        if owner_public is None:
                            result = {
                                "accepted": False,
                                "step_failed": "unwrap",
                                "reason": "No pairing yet: the phone must send its credentials first.",
                                "last_sequence": store.get_last(VEHICLE_ID),
                            }
                            _print_result(address, result)
                            connection.sendall(dumps_line(result))
                            continue
                        packet = None
                        try:
                            packet = decode_packet(incoming)
                            _print_request(line.decode("utf-8"), address)
                            result = process_command(
                                packet, vehicle_private, owner_public, store, VEHICLE_ID
                            )
                        except Exception as error:
                            result = {
                                "accepted": False,
                                "step_failed": "unwrap",
                                "reason": f"Could not read the packet: {error}",
                                "last_sequence": store.get_last(VEHICLE_ID),
                            }
                        _print_result(address, result)
                        print_resolution(packet, result)
                        _emit_result(result)
                        for extra in ("plaintext", "signature", "session_key"):
                            result.pop(extra, None)
                        connection.sendall(dumps_line(result))


def _emit_result(result: dict) -> None:
    emit(
        "car_result",
        **{key: result.get(key) for key in (
            "accepted", "step_failed", "reason", "command", "sequence", "timestamp",
            "previous_sequence", "last_sequence", "plaintext",
        )},
    )


def _reject_pairing(connection, reason: str) -> None:
    emit("car_pairing_rejected", reason=reason)
    panel("PAIRING  ·  REJECTED", [("text", reason), ("text", "Connection closed.")])
    connection.sendall(dumps_line({"type": "PAIRING_REJECTED", "reason": reason}))


def main() -> None:
    parser = argparse.ArgumentParser(description="AutoKey vehicle demo")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--no-pki", action="store_true",
                        help="accept bare public keys at pairing (the vulnerable baseline)")
    args = parser.parse_args()
    pki = not args.no_pki
    if pki and not (KEYS / "ca" / "ca_cert.pem").exists():
        print("No manufacturer CA found (keys/ca/ca_cert.pem). Run: python demo/generate_ca.py")
        print("Or start with --no-pki to run the vulnerable baseline.")
        sys.exit(1)
    vehicle_private = ensure_vehicle_material(pki)
    try:
        serve(args.host, args.port, pki=pki)
    except KeyboardInterrupt:
        print("\nCar stopped.")


if __name__ == "__main__":
    main()

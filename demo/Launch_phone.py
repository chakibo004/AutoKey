#!/usr/bin/env python3
"""Phone side of the live demo. Sends commands to the vehicle over TCP.

On the same machine as the car:
    python demo/Launch_phone.py --host 127.0.0.1 --port 5000

From another device, use the car's IP address:
    python demo/Launch_phone.py --host 192.168.1.20 --port 5000
"""

import argparse
import hashlib
import json
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from crypto.aes_gcm import encrypt_message, generate_session_key, pack_signed_command
from crypto.key_exchange import encrypt_session_key
from cryptography.hazmat.primitives import serialization

from crypto.signatures import (
    generate_owner_keypair,
    load_private_key_pem,
    save_private_key_pem,
    save_public_key_pem,
    sign_command,
)
from helper.demo_protocol import (
    b64_decode,
    dumps_line,
    encode_packet,
    is_pairing_message,
    make_pairing_message,
    print_resolution,
    public_key_from_pem_text,
)
from helper.demo_view import banner, menu, panel, status
from helper.events import emit
from helper.pki import (
    CA_CN,
    CertificateError,
    cert_pem_text,
    common_name,
    load_cert_from_text,
    load_cert_pem,
    make_account_request,
    make_csr,
    request_certificate,
    save_cert_pem,
    verify_certificate,
)
from receiver.response import open_response
from sender.command import create_command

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


def _stamp(when=None) -> str:
    moment = when or datetime.now(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_result(connection: socket.socket) -> dict:
    buffer = b""
    while b"\n" not in buffer:
        chunk = connection.recv(4096)
        if not chunk:
            raise ConnectionError("The car closed the connection.")
        buffer += chunk
    line, _rest = buffer.split(b"\n", 1)
    return json.loads(line.decode("utf-8"))


def _show_keys(owner_private, vehicle_public, origin: str) -> None:
    owner_public = owner_private.public_key()
    panel(
        "STEP 1  ·  KEYS ON THE PHONE",
        [
            ("text", "1  Owner RSA-2048 key pair"),
            ("text", "   Private key stays here: keys/owner/owner_private.pem"),
            ("text", "   Used to SIGN the command. Its certificate is SENT to the car at pairing."),
            ("text", f"   Public fingerprint { _fingerprint(owner_public) }"),
            ("text", _public_pem(owner_public)),
            ("text", ""),
            ("text", "2  Vehicle RSA-2048 public key"),
            ("text", f"   {origin}"),
            ("text", "   Used to ENCRYPT the AES session key. The phone has no vehicle private key."),
            ("text", f"   Public fingerprint { _fingerprint(vehicle_public) }"),
            ("text", _public_pem(vehicle_public)),
        ],
    )


def _print_request(packet: dict, session_key: bytes | None, plaintext: bytes | None, signature: bytes | None) -> None:
    shown = ""
    if plaintext is not None:
        try:
            shown = json.dumps(json.loads(plaintext.decode()), indent=2)
        except json.JSONDecodeError:
            shown = plaintext.decode()
    blocks: list[tuple] = [
        ("text", "2  Build the command plaintext"),
        ("text", shown or "(same plaintext as the previous packet)"),
        ("text", ""),
        ("text", "3  Sign that plaintext with the OWNER PRIVATE key (RSA-PSS, SHA-256)"),
    ]
    if signature is not None:
        blocks.append(("hex", "Signature", signature))
    blocks.append(("text", ""))
    blocks.append(("text", "4  Generate a fresh AES-256 session key"))
    if session_key is not None:
        blocks.append(("hex", "Session key", session_key))
    blocks.extend(
        [
            ("text", ""),
            ("text", "5  Encrypt plaintext and signature with that session key (AES-256-GCM)"),
            ("hex", "Nonce", packet["nonce"]),
            ("hex", "Ciphertext", packet["ciphertext"]),
            ("hex", "GCM tag", packet["tag"]),
            ("text", ""),
            ("text", "6  Encrypt only the session key with the VEHICLE PUBLIC key (RSA-OAEP)"),
            ("hex", "Wrapped session key", packet["encrypted_session_key"]),
        ]
    )
    panel("STEPS  ·  ENCRYPTION", blocks)
    panel(
        "STEP 7  ·  SENT OVER TCP",
        [
            ("text", "Only this JSON is sent. No plaintext, no private key, no raw session key."),
            ("text", json.dumps(encode_packet(packet), indent=2)),
        ],
    )


def _print_result(result: dict, session_key: bytes | None) -> None:
    if not result.get("accepted"):
        failed = result.get("step_failed", "replay")
        lines = [f"Failed check: {failed}", result.get("reason", "")]
        if failed == "replay" and result.get("reason") == "replayed or old sequence number":
            lines.append("The signature was still valid. The sequence counter rejected the copy.")
        status(False, "\n".join(line for line in lines if line))
        return

    reply = result["reply"]
    opened = open_response(
        b64_decode(reply["nonce"]),
        b64_decode(reply["ciphertext"]),
        b64_decode(reply["tag"]),
        _print_result.vehicle_public,
        session_key,
        expected_sequence_number=result["sequence"],
    )
    emit("phone_reply_opened", status=opened["status"], command=opened["command"],
         sequence=opened["sequence_number"], details=opened["details"],
         reply_nonce=reply["nonce"],
         signer_fingerprint=_fingerprint(_print_result.vehicle_public))
    panel(
        f"STEPS  ·  DECRYPT THE REPLY  ·  {opened['status']}",
        [
            ("text", f"8  Decrypt the reply with the same AES session key. {opened['command']} #{opened['sequence_number']}."),
            ("text", "9  Verify the reply with the VEHICLE PUBLIC key."),
            ("kv", "Details", opened["details"]),
            ("hex", "Reply nonce", b64_decode(reply["nonce"])),
            ("hex", "Reply ciphertext", b64_decode(reply["ciphertext"])),
            ("hex", "Reply tag", b64_decode(reply["tag"])),
        ],
    )


class Phone:
    def __init__(self, connection: socket.socket, owner_private, vehicle_public):
        self.connection = connection
        self.owner_private = owner_private
        self.vehicle_public = vehicle_public
        self.next_sequence = 1
        self.last_wire = None
        self.last_session_key = None
        self.last_plaintext = None
        self.last_signature = None
        _print_result.vehicle_public = vehicle_public

    def send_packet(
        self,
        packet: dict,
        session_key: bytes | None,
        note: str,
        plaintext: bytes | None = None,
        signature: bytes | None = None,
    ) -> None:
        wire = dumps_line(encode_packet(packet))
        self.connection.sendall(wire)
        emit("packet_sent", note=note, packet=encode_packet(packet),
             plaintext=plaintext.decode() if plaintext else None,
             signature_bytes=len(signature) if signature else None,
             signature=signature.hex() if signature else None,
             session_key=session_key.hex() if session_key else None)
        banner("PHONE", note)
        _print_request(packet, session_key, plaintext, signature)
        result = _read_result(self.connection)
        _print_result(result, session_key)
        print_resolution(packet, result, plaintext, signature)
        emit("phone_result", accepted=result.get("accepted"),
             step_failed=result.get("step_failed"), reason=result.get("reason"),
             sequence=result.get("sequence"), next_sequence=self.next_sequence,
             reply=result.get("reply"))

    def send_action(self, action: str, when=None) -> None:
        command = create_command(VEHICLE_ID, action, self.next_sequence, _stamp(when))
        payload, signature = sign_command(command, self.owner_private)
        session_key = generate_session_key()
        nonce, ciphertext, tag = encrypt_message(
            pack_signed_command(payload, signature), session_key
        )
        packet = {
            "encrypted_session_key": encrypt_session_key(session_key, self.vehicle_public),
            "nonce": nonce,
            "ciphertext": ciphertext,
            "tag": tag,
        }
        self.last_wire = packet
        self.last_session_key = session_key
        self.last_plaintext = payload
        self.last_signature = signature
        self.next_sequence += 1
        self.send_packet(
            packet,
            session_key,
            f"Phone built {action} #{command['sequence_number']}",
            payload,
            signature,
        )

    def replay(self) -> None:
        if self.last_wire is None:
            print("\nSend a command first.")
            return
        self.send_packet(
            self.last_wire,
            self.last_session_key,
            "Phone resent the exact last TCP packet.",
            self.last_plaintext,
            self.last_signature,
        )

    def tamper(self) -> None:
        if self.last_wire is None:
            print("\nSend a command first.")
            return
        packet = dict(self.last_wire)
        flipped = bytearray(packet["ciphertext"])
        flipped[0] ^= 0x01
        packet["ciphertext"] = bytes(flipped)
        self.send_packet(
            packet,
            self.last_session_key,
            "Phone flipped one ciphertext bit and sent that over TCP.",
            self.last_plaintext,
            self.last_signature,
        )


def _menu(phone: Phone) -> None:
    menu(
        [
            f"Vehicle {VEHICLE_ID}     next sequence {phone.next_sequence}",
            "",
            "[1]  Unlock          [2]  Lock           [3]  Start",
            "[4]  Replay packet   [5]  Flip one bit   [6]  Expired time",
            "[q]  Quit",
        ]
    )


def ensure_owner_material(pki: bool):
    """The phone provisions its own key pair on first run, like a real owner device."""
    (KEYS / "owner").mkdir(parents=True, exist_ok=True)
    key_path = KEYS / "owner" / "owner_private.pem"
    if not key_path.exists():
        owner_private, owner_public = generate_owner_keypair()
        save_private_key_pem(key_path, owner_private)
        save_public_key_pem(KEYS / "owner" / "owner_public.pem", owner_public)
        banner("PHONE", "First run: generated the owner key pair on THIS device (keys/owner/).")
    owner_private = load_private_key_pem(key_path)
    if pki:
        cert_path = KEYS / "owner" / "owner_cert.pem"
        if not cert_path.exists():
            ca_key_path = KEYS / "ca" / "ca_private.pem"
            if not ca_key_path.exists():
                print("No manufacturer CA found (keys/ca/ca_private.pem).")
                print("The phone needs it to obtain its certificate. Run: python demo/generate_ca.py")
                print("Or start with --no-pki to run the vulnerable baseline.")
                sys.exit(1)
            account_path = KEYS / "owner" / "account_private.pem"
            if not account_path.exists():
                print("The owner account credential is missing — run demo/generate_ca.py")
                print("Or start with --no-pki to run the vulnerable baseline.")
                sys.exit(1)
            csr = make_csr(owner_private, f"AutoKey Owner {VEHICLE_ID}")
            account_signature = make_account_request(
                csr, load_private_key_pem(account_path)
            )
            cert = request_certificate(
                load_private_key_pem(ca_key_path),
                load_cert_pem(KEYS / "ca" / "ca_cert.pem"),
                csr,
                VEHICLE_ID,
                "account-5102",
                "owner",
                KEYS / "ca" / "registry.json",
                account_signature=account_signature,
            )
            save_cert_pem(cert_path, cert)
            banner("PHONE", f"Certificate issued by '{CA_CN}': CN=AutoKey Owner {VEHICLE_ID}.")
    return owner_private


def main() -> None:
    parser = argparse.ArgumentParser(description="AutoKey phone demo")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--no-pki", action="store_true",
                        help="send a bare public key at pairing (the vulnerable baseline)")
    args = parser.parse_args()
    pki = not args.no_pki
    if pki and not (KEYS / "ca" / "ca_cert.pem").exists():
        print("No manufacturer CA found (keys/ca/ca_cert.pem). Run: python demo/generate_ca.py")
        print("Or start with --no-pki to run the vulnerable baseline.")
        sys.exit(1)
    owner_private = ensure_owner_material(pki)
    owner_cert = load_cert_pem(KEYS / "owner" / "owner_cert.pem") if pki else None
    banner("PHONE", f"Connecting to the car at {args.host}:{args.port}")
    connection = socket.create_connection((args.host, args.port))

    # Pairing, step 1: the car sends ITS credentials over this connection.
    greeting = _read_result(connection)
    if greeting.get("type") == "PAIRING_REJECTED":
        print(f"Pairing rejected by the car: {greeting.get('reason')}")
        emit("phone_pairing_failed", reason=f"Pairing rejected by the car: {greeting.get('reason')}")
        connection.close()
        sys.exit(1)
    if not is_pairing_message(greeting):
        print("The car did not send a pairing message. Is this an AutoKey car?")
        connection.close()
        sys.exit(1)
    if pki:
        cert_pem = greeting.get("certificate_pem")
        if not cert_pem:
            print("The car sent no certificate, but this phone runs with PKI on.")
            print("Refusing to trust an unproven key. (Start the car without --no-pki.)")
            connection.close()
            sys.exit(1)
        try:
            vehicle_cert = load_cert_from_text(cert_pem)
            vehicle_public = verify_certificate(
                vehicle_cert, load_cert_pem(KEYS / "ca" / "ca_cert.pem"), f"AutoKey Vehicle {VEHICLE_ID}"
            )
        except CertificateError as reason:
            print(f"VEHICLE CERTIFICATE REJECTED: {reason}")
            emit("phone_pairing_failed", reason=f"VEHICLE CERTIFICATE REJECTED: {reason}",
                 presented_cn=common_name(vehicle_cert))
            print("The pairing stops here. This is the attack the CA root prevents.")
            connection.close()
            sys.exit(1)
        origin = (
            f"RECEIVED over the connection, certificate VERIFIED "
            f"(CN='{common_name(vehicle_cert)}', signed by '{CA_CN}')"
        )
    else:
        vehicle_public = public_key_from_pem_text(greeting["public_key_pem"])
        origin = "RECEIVED over the connection -- NO CERTIFICATE, trusted blindly (TOFU)."
    _show_keys(owner_private, vehicle_public, origin)
    banner("PHONE", "Pairing: vehicle credentials received. Sending the owner credentials.")

    # Pairing, step 2: the phone answers with its own credentials.
    answer = make_pairing_message(
        owner_private.public_key(), "owner",
        cert_pem_text(owner_cert) if pki else None,
    )
    connection.sendall(dumps_line(answer))
    banner("PHONE", "Connected and paired. Choose an action.")
    phone = Phone(connection, owner_private, vehicle_public)
    emit("phone_paired", pki=pki, origin=origin, next_sequence=phone.next_sequence,
         vehicle_fingerprint=_fingerprint(vehicle_public))
    actions = {"1": "UNLOCK", "2": "LOCK", "3": "START"}
    try:
        while True:
            _menu(phone)
            try:
                choice = input("> ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if choice in actions:
                phone.send_action(actions[choice])
            elif choice == "4":
                phone.replay()
            elif choice == "5":
                phone.tamper()
            elif choice == "6":
                phone.send_action("UNLOCK", datetime.now(timezone.utc) - timedelta(minutes=2))
            elif choice in {"q", "quit", "exit"}:
                break
            else:
                print("Choose 1-6, or q.")
    finally:
        connection.close()


if __name__ == "__main__":
    main()

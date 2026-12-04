#!/usr/bin/env python3
"""Create the manufacturer CA and its registration database.

    python demo/generate_ca.py
"""

import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cryptography.hazmat.primitives import serialization

from crypto.key_exchange import generate_vehicle_keypair
from crypto.signatures import (
    generate_owner_keypair,
    load_private_key_pem,
    save_private_key_pem,
    save_public_key_pem,
)
from helper.demo_protocol import public_key_pem_text
from helper.pki import (
    CA_CN,
    generate_ca,
    issue_certificate,
    key_fingerprint,
    load_cert_pem,
    save_cert_pem,
)

KEYS = _REPO_ROOT / "keys"
VEHICLE_ID = "CAR_001"
ACCOUNT_ID = "account-5102"


def generate_and_save_ca() -> None:
    (KEYS / "ca").mkdir(parents=True, exist_ok=True)
    if not (KEYS / "ca" / "ca_cert.pem").exists():
        ca_key, ca_cert = generate_ca()
        save_private_key_pem(KEYS / "ca" / "ca_private.pem", ca_key)
        save_cert_pem(KEYS / "ca" / "ca_cert.pem", ca_cert)
        print(f"Created manufacturer CA '{CA_CN}':")
        print("  keys/ca/ca_cert.pem     the root every device trusts (public)")
        print("  keys/ca/ca_private.pem  signs device certificates (simulated manufacturer server)")
    else:
        ca_key = None
        ca_cert = None
        print(f"CA already exists in {KEYS} (reusing it).")

    (KEYS / "owner").mkdir(parents=True, exist_ok=True)
    account_path = KEYS / "owner" / "account_private.pem"
    if not account_path.exists():
        account_private, account_public = generate_owner_keypair()
        save_private_key_pem(account_path, account_private)
        save_public_key_pem(KEYS / "owner" / "account_public.pem", account_public)
        print("  keys/owner/account_private.pem  account credential for owner certificate requests")
    else:
        account_public = load_private_key_pem(account_path).public_key()

    (KEYS / "vehicle").mkdir(parents=True, exist_ok=True)
    vehicle_key_path = KEYS / "vehicle" / "vehicle_private.pem"
    vehicle_cert_path = KEYS / "vehicle" / "vehicle_cert.pem"
    if not vehicle_key_path.exists():
        if ca_key is None:
            ca_key = load_private_key_pem(KEYS / "ca" / "ca_private.pem")
            ca_cert = load_cert_pem(KEYS / "ca" / "ca_cert.pem")
        vehicle_private, vehicle_public = generate_vehicle_keypair()
        save_private_key_pem(vehicle_key_path, vehicle_private)
        save_public_key_pem(KEYS / "vehicle" / "vehicle_public.pem", vehicle_public)
        cert = issue_certificate(
            ca_key, ca_cert, vehicle_public, f"AutoKey Vehicle {VEHICLE_ID}"
        )
        save_cert_pem(vehicle_cert_path, cert)
        print("  keys/vehicle/vehicle_private.pem + vehicle_cert.pem  factory-provisioned vehicle identity")
    else:
        vehicle_public = load_private_key_pem(vehicle_key_path).public_key()

    account_pem = public_key_pem_text(account_public)

    registry = {
        VEHICLE_ID: {
            "account": ACCOUNT_ID,
            "account_public_key": account_pem,
            "vehicle_key_fingerprint": key_fingerprint(vehicle_public),
        }
    }
    registry_path = KEYS / "ca" / "registry.json"
    registry_path.write_text(json.dumps(registry, indent=2) + "\n")
    print(f"  keys/ca/registry.json   VIN ownership + factory bindings ({VEHICLE_ID}={ACCOUNT_ID})")


if __name__ == "__main__":
    generate_and_save_ca()
    if (KEYS / "ca" / "ca_cert.pem").exists():
        print(f"CA subject: {load_cert_pem(KEYS / 'ca' / 'ca_cert.pem').subject.rfc4514_string()}")
#!/usr/bin/env python3
"""Generate owner RSA key pair PEM files under keys/ (local demo only)."""

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from crypto.signatures import (
    generate_owner_keypair,
    save_private_key_pem,
    save_public_key_pem,
)

KEYS_DIR = Path(__file__).resolve().parent.parent / "keys"


def main() -> None:
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    private_key, public_key = generate_owner_keypair()
    save_private_key_pem(KEYS_DIR / "owner_private.pem", private_key)
    save_public_key_pem(KEYS_DIR / "owner_public.pem", public_key)
    print(f"Wrote {KEYS_DIR / 'owner_private.pem'}")
    print(f"Wrote {KEYS_DIR / 'owner_public.pem'}")


if __name__ == "__main__":
    main()
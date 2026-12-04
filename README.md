# AutoKey

Secure remote vehicle command prototype (INSE 6110).

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest tests/ -v
```

## Project status

### Member 1 — Command formatting & SHA-256 — **Done**

- [x] JSON command structure (`vehicle_id`, command type, rolling sequence, timestamp)
- [x] SHA-256 hashing
- [x] Prepare command data for digital signing (deterministic `serialize_command`)
- [x] Tests for modifications affecting the hash

**Code:** `sender/command.py`, `crypto/hashing.py`, `tests/test_command.py`, `tests/test_hashing.py`

### Member 2 — RSA digital signatures — **Done**

- [x] Generate owner RSA key pair
- [x] Command signing (RSA-PSS + SHA-256)
- [x] Signature verification with owner public key
- [x] Tests for invalid signatures and modified commands

**Code:** `crypto/signatures.py`, `tests/test_signatures.py`, `scripts/generate_owner_keys.py`

### Member 3 — AES-256-GCM encryption — **Done**

- [x] Generate AES session keys
- [x] AES-256-GCM encryption and decryption
- [x] Fresh random nonce per encryption
- [x] Authentication tag verification
- [x] Tests for modified ciphertext

**Code:** `crypto/aes_gcm.py`, `tests/test_aes_gcm.py`

### Member 4 — RSA-OAEP key exchange — **Done**

- [x] Generate vehicle RSA key pair (RSA-2048, e = 65537)
- [x] Encrypt AES session key with RSA-OAEP (SHA-256, MGF1-SHA-256)
- [x] Session key recovery on vehicle side
- [x] Tests for secure key exchange

**Code:** `crypto/key_exchange.py`, `tests/test_key_exchange.py` 

### Member 5 — Replay protection & vehicle response — Done
[x] Rolling sequence counter validation
[x] Timestamp validation
[x] Detect and reject replayed commands
[x] Vehicle signed response
[x] Encrypt response (same session key, new nonce)
[x] Tests for invalid and replayed responses
Code: security/replay_protection.py, receiver/response.py, tests/test_replay_protection.py, tests/test_response.py


**Code:** `security/`, `receiver/`, related tests (to be added)

---

## Member 1 — Command formatting

Commands are JSON objects with `vehicle_id`, `command`, `sequence_number`, and `timestamp`. Use `create_command` and `serialize_command` in `sender/command.py` for a canonical byte representation.

## Member 2 — Owner RSA signatures

Sign the **exact bytes** from `serialize_command(command)` with the owner **private** key (RSA-PSS + SHA-256); the vehicle verifies with the owner **public** key. Owner PEM demo: `python scripts/generate_owner_keys.py`. API in `crypto/signatures.py` (`sign_payload`, `verify_payload`, `sign_command`).

Member 5 — Replay protection & vehicle response
After the owner's signature is verified, the vehicle calls check_command(store, command) from security/replay_protection.py. A command is accepted only if its sequence_number is higher than the last accepted one for that vehicle_id and its timestamp is no more than 30 s old (5 s clock tolerance). The counter is updated with update_sequence_number only after the command is authenticated. The vehicle then builds a reply with create_response (it echoes the command's sequence_number), and protect_response signs it with the vehicle private key (sign_payload) and encrypts it with the same session key and a new nonce (encrypt_message, associated data "AUTOKEY-RESPONSE-v1"). The owner app uses open_response to decrypt, verify the vehicle signature and check the sequence_number.


## Member 3 — AES-256-GCM encryption

Combine `payload` and `signature` with `pack_signed_command`, then encrypt the result under a random **AES-256** session key. The vehicle checks the GCM **tag** then decrypts, and raises `InvalidTag` if the ciphertext, tag, nonce, key or associated data was changed, then unpack_signed_command to get back `payload` and `signature`. API in `crypto/aes_gcm.py`.

## Member 4 — RSA-OAEP key exchange

Generate an independent **RSA-2048** key pair for the vehicle. Encrypt the AES-256 session key with the vehicle **public** key using RSA-OAEP (SHA-256 + MGF1-SHA-256); the vehicle recovers it with its **private** key. Failed key recovery raises `SessionKeyRecoveryError`. API in `crypto/key_exchange.py` (`generate_vehicle_keypair`, `encrypt_session_key`, `decrypt_session_key`).






---

## End-to-end integration (how everything connects)

When Members 3–5 are done, the full **owner app → vehicle → owner app** flow should look like this. Transport (TCP/HTTP, etc.) is a team choice, we can adapt that later when we finish everything; crypto order is fixed.

### Keys at pairing

| Location | Material |
|----------|----------|
| Owner phone / `sender/` | Owner **private** RSA (`owner_private.pem`) |
| Vehicle / `receiver/` | Owner **public** RSA, vehicle **private** RSA (for responses & OAEP) |
| Owner phone | Vehicle **public** RSA (to wrap session key with OAEP) |

Never commit private PEM files (see `.gitignore`).

### Command path (phone → vehicle)

| Step | Layer | Module | Action |
|------|-------|--------|--------|
| 1 | Command | `sender/command.py` | `create_command` → `serialize_command` → `payload` bytes |
| 2 | Sign | `crypto/signatures.py` | `sign_payload` / `sign_command` → `signature` bytes |
| 3 | Pack | `crypto/aes_gcm.py` | `pack_signed_command(payload, signature)` → inner plaintext |
| 4 | Session key | `crypto/aes_gcm.py` | Generate random AES-256 session key (per command session) |
| 5 | Encrypt body | `crypto/aes_gcm.py` | AES-256-GCM encrypt inner plaintext with **new nonce** → ciphertext + tag |
| 6 | Wrap key | `crypto/key_exchange.py` | RSA-OAEP encrypt session key with **vehicle public** key |
| 7 | Send | `sender/` + transport | Send wire message: wrapped session key + nonce + ciphertext + tag (+ metadata as agreed) |
| 8 | Unwrap key | `crypto/key_exchange.py` | Vehicle RSA-OAEP decrypt → session key |
| 9 | Decrypt | `crypto/aes_gcm.py` | GCM decrypt + verify tag → inner plaintext → `unpack_signed_command` |
| 10 | Verify | `crypto/signatures.py` | `verify_payload(payload, signature, owner_public)` |
| 11 | Replay | `security/replay_protection.py` | Validate `sequence_number` and `timestamp`; reject replays |
| 12 | Execute | `receiver/` | If all OK, apply command (e.g. UNLOCK); update last-seen counter |

Reject at any failure step (do not execute).

### Response path (vehicle → phone)

| Step | Layer | Module | Action |
|------|-------|--------|--------|
| 1 | Build status | `receiver/response.py` | Status including echoed **sequence_number** |
| 2 | Sign | `crypto/signatures.py` (vehicle key) | Sign response bytes with **vehicle private** key (team API TBD) |
| 3 | Encrypt | `crypto/aes_gcm.py` | Encrypt signed response with **same session key**, **new nonce** |
| 4 | Send | `receiver/` + transport | Reply on same channel |
| 5 | Decrypt & verify | Owner app | GCM decrypt → verify vehicle signature → update UI / state |

### Wire message (conceptual)

Exact JSON/binary layout is for Members 3–4 to define; logically the **outbound command** must carry at least:

- Encrypted session key (RSA-OAEP to vehicle)
- GCM nonce, ciphertext, authentication tag
- (Optional) `vehicle_id` or routing fields in the clear

The **decrypted inner plaintext** must always yield `payload` + `signature` for Member 2 verify on the command path.

### Repository map (target layout)

```text
sender/          Owner app: command build (+ later send)
receiver/        Vehicle: receive, execute, respond
crypto/
  hashing.py     Member 1
  signatures.py  Member 2 (owner sign/verify; vehicle sign for responses)
  aes_gcm.py     Member 3
  key_exchange.py Member 4
security/        Member 5 replay + policy
tests/           One test file per module + integration test when ready
```

### Integration & demo

- **Unit tests:** each member’s `tests/test_*.py` (run with `pytest tests/ -v`).
- **Full pipeline:** add a team-owned `main.py` or integration test that chains sender → crypto → receiver in-process first, then over the network if required for the demo.
- **Order to merge:** `main` ← M1 → M2 → M3 + M4 (tight coupling) → M5 → integration.

### Flow diagram

```mermaid
sequenceDiagram
    participant Owner as OwnerApp_sender
    participant Crypto as crypto_layers
    participant Net as Network
    participant Veh as Vehicle_receiver
    participant Sec as security

    Owner->>Owner: create_command serialize_command
    Owner->>Crypto: sign payload
    Crypto->>Crypto: AES-GCM encrypt inner plaintext
    Crypto->>Crypto: RSA-OAEP wrap session key
    Owner->>Net: send wire message
    Net->>Veh: deliver
    Veh->>Crypto: OAEP unwrap session key
    Veh->>Crypto: GCM decrypt
    Veh->>Crypto: verify_payload owner public
    Veh->>Sec: replay timestamp checks
    Sec->>Veh: accept or reject
    Veh->>Crypto: sign response encrypt new nonce
    Veh->>Net: reply
    Net->>Owner: deliver decrypt verify
```

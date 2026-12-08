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

### Member 2 — RSA-PSS signatures and certificates — **Done**

- [x] Generate owner RSA key pair
- [x] Command signing (RSA-PSS + SHA-256)
- [x] Signature verification with owner public key
- [x] Tests for invalid signatures and modified commands
- [x] Manufacturer root CA, registry, and vehicle certificate at provisioning
- [x] Owner CSR plus a detached account signature (RSA-PSS)
- [x] Certificate check: CA signature, validity window, exact common name

**Code:** `crypto/signatures.py`, `demo/helper/pki.py`, `demo/generate_ca.py`, `tests/test_signatures.py`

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

### Member 5 — Replay protection & vehicle response — **Done**

- [x] Rolling sequence counter validation
- [x] Timestamp validation
- [x] Detect and reject replayed commands
- [x] Vehicle signed response
- [x] Encrypt response (same session key, new nonce)
- [x] Tests for invalid and replayed responses

**Code:** `security/replay_protection.py`, `receiver/response.py`, `tests/test_replay_protection.py`, `tests/test_response.py`

---

## Member 1 — Command formatting

Commands are JSON objects with `vehicle_id`, `command`, `sequence_number`, and `timestamp`. Use `create_command` and `serialize_command` in `sender/command.py` for a canonical byte representation.

## Member 2 — RSA-PSS signatures and certificates

Commands and responses are signed with RSA-PSS and SHA-256. `sign_payload`, `verify_payload`, and `sign_command` live in `crypto/signatures.py`. The owner private key signs the exact bytes from `serialize_command`. The vehicle checks that signature with the owner public key.

Certificates are in `demo/helper/pki.py`, and `demo/generate_ca.py` provisions them. The manufacturer root signs leaf certificates with PKCS#1 v1.5 and SHA-256. The root certificate is valid for 3650 days. Each leaf is valid for 365 days. The vehicle certificate (`CN=AutoKey Vehicle CAR_001`) is issued at provisioning, and the SHA-256 fingerprint of that public key is stored in `keys/ca/registry.json`. The phone generates its own device key, builds a CSR with `make_csr` (signed by the device key), and attaches a detached RSA-PSS signature from `account_private.pem` with `make_account_request`. `request_certificate` issues `CN=AutoKey Owner CAR_001` when the CSR signature is valid, the VIN is registered to that account, and the account signature matches the registry. A vehicle key that does not match the stored fingerprint is refused. `verify_certificate` accepts a certificate when the root signature is valid, the date is inside the validity window, and the common name is exact. The phone expects `AutoKey Vehicle CAR_001`. The car expects `AutoKey Owner CAR_001`. Both sides load `keys/ca/ca_cert.pem`. The exchange itself is under **Keys at pairing**.

## Member 3 — AES-256-GCM encryption

Combine `payload` and `signature` with `pack_signed_command`, then encrypt the result under a random **AES-256** session key. The vehicle checks the GCM **tag** then decrypts, and raises `InvalidTag` if the ciphertext, tag, nonce, key or associated data was changed, then unpack_signed_command to get back `payload` and `signature`. API in `crypto/aes_gcm.py`.

## Member 4 — RSA-OAEP key exchange

Generate an independent **RSA-2048** key pair for the vehicle. Encrypt the AES-256 session key with the vehicle **public** key using RSA-OAEP (SHA-256 + MGF1-SHA-256); the vehicle recovers it with its **private** key. Failed key recovery raises `SessionKeyRecoveryError`. API in `crypto/key_exchange.py` (`generate_vehicle_keypair`, `encrypt_session_key`, `decrypt_session_key`).

## Member 5 — Replay protection & vehicle response

After the owner's signature is verified, the vehicle calls check_command(store, command) from security/replay_protection.py. A command is accepted only if its sequence_number is higher than the last accepted one for that vehicle_id and its timestamp is no more than 30 s old (5 s clock tolerance). The counter is updated with update_sequence_number only after the command is authenticated. The vehicle then builds a reply with create_response (it echoes the command's sequence_number), and protect_response signs it with the vehicle private key (sign_payload) and encrypts it with the same session key and a new nonce (encrypt_message, associated data "AUTOKEY-RESPONSE-v1"). The owner app uses open_response to decrypt, verify the vehicle signature and check the sequence_number.

---

## End-to-end integration (how everything connects)

The full **owner app → vehicle → owner app** flow is below. Transport (TCP/HTTP, etc.) is a team choice; the crypto order is fixed.

### Keys at pairing

Each side generates its **own** key pair directly on its own machine — each launcher self-provisions on first run; private keys never travel. With the PKI enabled (default), each key travels inside a **certificate** signed by the manufacturer CA ("AutoKey Root CA"), and the receiver verifies the CA signature, the subject identity, and the validity window **before pinning anything**:

| Machine | Command | What happens on first run | Loads at start | Sends at pairing |
|---------|---------|---------------------------|----------------|-------------------|
| Manufacturer | `python demo/generate_ca.py` | CA root: registry, vehicle identity, account credential | — | (issues vehicle cert at provisioning; signs owner CSRs) |
| Phone | `python demo/Launch_phone.py` | Generates the owner device pair; CSR signed by account key | `keys/owner/owner_private.pem` + `owner_cert.pem` (plus `account_private.pem` from the manufacturer) | owner certificate → to the car |
| Car | `python demo/Launch_Car.py` | Loads the manufacturer-issued vehicle key + certificate | `keys/vehicle/vehicle_private.pem` + `vehicle_cert.pem` | vehicle certificate → to the phone |

The `keys/` folder is organized one subfolder per party: `keys/ca/` (root certificate, signing key, `registry.json`), `keys/owner/` (owner device keys, `account_private.pem` account credential), `keys/vehicle/` (manufacturer-issued vehicle key + certificate).

`keys/ca/registry.json` binds each VIN to an account and records `account_public_key` (PEM) plus `vehicle_key_fingerprint` (SHA-256 of the vehicle public key). The vehicle certificate is issued by the CA root at provisioning time, not on first car boot. Owner devices still send a CSR, but the CA also requires a detached signature from `account_private.pem` over the CSR bytes — claiming `account-5102` without that key is refused. Vehicle re-enrollment with a different key is refused via key continuity. During pairing the two **certificates** are exchanged over the connection; `PAIRING_REJECTED` closes the connection when verification fails. `--no-pki` restores the vulnerable baseline (bare public keys, trust-on-first-use). Never commit private PEM files (see `.gitignore`).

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
| 1 | Build status | `receiver/response.py` | `create_response`, including the echoed **sequence_number** |
| 2 | Sign and encrypt | `receiver/response.py` | `protect_response`: sign with the **vehicle private** key, encrypt with the **same session key** and a **new nonce** |
| 3 | Send | `receiver/` + transport | Reply on the same channel |
| 4 | Decrypt and verify | Owner app | `open_response` with the vehicle **public** key |

### Wire message (actual format, in `demo/helper/demo_protocol.py`)

One JSON object per TCP line. Binary fields are base64. A fresh connection starts with the **pairing exchange** — two `PAIRING` messages carrying each side's public key — and then every command packet carries exactly four fields:

```json
{
  "encrypted_session_key": "<base64, 256 bytes, RSA-OAEP to the vehicle>",
  "nonce": "<base64, 12 bytes, AES-GCM>",
  "ciphertext": "<base64, packed payload + owner signature>",
  "tag": "<base64, 16 bytes, AES-GCM>"
}
```

The decrypted inner plaintext is `4-byte length || payload || signature`, split by `unpack_signed_command` for Member 2 verify on the command path. The vehicle's reply is the same line format with `nonce`, `ciphertext`, `tag` of the encrypted response plus plain status fields (`accepted`, `command`, `sequence`, `reason`).

### Repository map

```text
demo/
  Launch_Car.py        Vehicle process: TCP server, decrypt, verify, replay check, reply
  Launch_phone.py      Owner process: TCP client, sign, encrypt, wrap, send
  Attacker_Proxy.py    Man-in-the-middle: captures traffic and launches the attacks
  generate_ca.py       CA root: registry + vehicle identity + account credential
  helper/
    demo_protocol.py   Wire format (base64 JSON line) + vehicle crypto pipeline + RESOLUTION panel
    demo_view.py       Box drawing for the terminal panels
    pki.py             Member 2: CA root, registry, CSR, certificate verification
sender/          Owner app: command build (Member 1)
receiver/        Vehicle: response build/open (Member 5)
crypto/
  hashing.py     Member 1
  signatures.py  Member 2 (RSA-PSS sign/verify)
  aes_gcm.py     Member 3
  key_exchange.py Member 4
security/        Member 5 replay protection
tests/           One test file per module + integration tests in test_key_exchange.py
demo/            Launchers (car, phone, attacker), CA provisioning, helpers, wire format
run_demo.sh      Launches car, attacker and phone in three terminals
```

### Integration & demo

- **Unit tests:** each member's `tests/test_*.py` (run with `pytest tests/ -q`; 72 tests).
- **Integration tests:** `tests/test_key_exchange.py` chains the full command path in-process (`test_full_command_path`), proves the wire packet exposes no secrets, and rejects forged signatures even after successful key recovery.
- **Live pipeline:** the `demo/` launchers chain sender → crypto → receiver over real TCP between two processes — that is the running integration layer; there is intentionally no `main.py`.
- **Merged:** all five member branches are merged to `main` (M1 → M2 → M3 → M4 → M5).

## Demonstration

```bash
./run_demo.sh
```

This opens three terminals in order: **Car** (port 5000), **Attacker** (proxy on 6000 → car 5000), **Phone** (connects to the *attacker* on 6000). Send one honest UNLOCK from the phone so the attacker captures the packet, then drive the attack menu from the attacker terminal. Each attack is rejected by a different layer — and with the PKI on (default), the pairing substitution (5) is rejected during pairing itself.

If GNOME Terminal fails to open the windows, start the three programs yourself from the `AutoKey` directory, in this order:

```bash
python demo/Launch_Car.py
python demo/Attacker_Proxy.py
python demo/Launch_phone.py --port 6000
```

Wait until the car is listening, then start the attacker, then the phone.

The same three programs can be driven from the browser:

```bash
python demo/web/server.py
```

Then open `http://localhost:8765`. The page starts the car, the attacker, and the phone, and types their menus.

Start both `demo/Launch_Car.py --no-pki` and `demo/Launch_phone.py --no-pki` to replay the vulnerable baseline where those attacks succeed:

| Attack | Attacker's power | Without PKI (`--no-pki`) | With certificates (default) |
|--------|------------------|--------------------------|------------------------------|
| 1 · Replay captured packet | eavesdropper, perfect copy | caught: sequence counter | caught: sequence counter |
| 2 · Flip one ciphertext bit | active on the wire | caught: AES-GCM tag | caught: AES-GCM tag |
| 3 · Forge with own key | own RSA key pair | caught: owner signature | caught: owner signature |
| 4 · Stolen owner key, expired | the owner private key | caught: timestamp window | caught: timestamp window |
| 5 · Impostor certificate in transit | swaps the vehicle credentials at pairing | **succeeds**: invisible MITM | **blocked**: phone rejects the self-signed certificate |
| 6 · Claim account-5102 for an owner cert | valid owner CSR, correct account string, no account signature | — | **blocked**: request is not signed by the account owner |
| 7 · Impersonate the car (re-issuance) | valid vehicle CSR with the attacker's key | — | **blocked**: key does not match the manufacturer's record for this VIN |

With the PKI on, the pairing substitution (5) is rejected during pairing itself, and the two CA-refusal attacks (6, 7) never produce a certificate at all. Because the public keys travel over the connection, the substitution in 5 happens purely on the wire — no file is ever touched.

The single-process fallback (`demo.py`) was removed; the three-terminal demo is the reference demonstration.

### Flow diagram

```mermaid
sequenceDiagram
    participant Mfr as CA_root_manufacturer
    participant Own as OwnerApp_sender
    participant Veh as Vehicle_receiver

    Mfr->>Mfr: generate root CA + registry (account, account_public_key, vehicle_key_fingerprint)
    Mfr->>Mfr: issue vehicle certificate (CN=AutoKey Vehicle CAR_001) at provisioning
    Own->>Own: generate owner device key pair
    Own->>Mfr: CSR signed by device key + detached account signature
    Mfr->>Mfr: verify CSR signature + account signature against registry
    Mfr->>Own: issue owner certificate (CN=AutoKey Owner CAR_001)
    Own->>Veh: PAIRING: owner public key + certificate
    Veh->>Veh: verify certificate vs AutoKey Root CA (signature, window, CN)
    Veh->>Own: PAIRING: vehicle public key + manufacturer certificate
    Own->>Own: verify certificate vs AutoKey Root CA (signature, window, CN)
    Own->>Own: create_command serialize_command
    Own->>Own: sign_payload owner private (RSA-PSS)
    Own->>Own: pack_signed_command AES-256-GCM encrypt (fresh session key + nonce)
    Own->>Veh: wire message: OAEP-wrapped session key + nonce + ciphertext + tag
    Veh->>Veh: decrypt_session_key (RSA-OAEP vehicle private)
    Veh->>Veh: decrypt_message verify GCM tag
    Veh->>Veh: unpack_signed_command verify_payload owner public
    Veh->>Veh: check_command sequence counter + 30 s timestamp window
    Veh->>Veh: accept or reject (counter updated only after acceptance)
    Veh->>Own: response: sign vehicle private + AES-GCM same key new nonce
    Own->>Own: open_response decrypt verify vehicle signature check sequence
```

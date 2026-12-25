# Encrypted File Transfer & Secure File Storage

A terminal-only Python client-server application that encrypts files **on the client**
before uploading them in chunks to a FastAPI server over HTTPS. The server stores only
ciphertext and metadata; encryption keys never leave the client.

Week 4 IT OJT Project — Python 3.10+, FastAPI, HTTPX, `cryptography`, pytest.

---

## Features

- **AES-256-GCM** authenticated encryption with a fresh CSPRNG 96-bit nonce per chunk
  and a nonce registry that refuses reuse (persisted in the local key bundle).
- **AAD binding** of every chunk to its file UUID, chunk index, and total chunk count.
- **HMAC-SHA256** integrity layer with a key derived separately via **HKDF-SHA256**:
  per-chunk HMAC plus an order-sensitive whole-file HMAC chain. Verified on the client
  **before** any decryption or file write.
- **HTTPS/TLS** with a locally generated CA; client uses an explicit CA bundle and
  never disables certificate verification.
- **Bearer-token authentication** from environment variables, constant-time token
  comparison, per-host failure throttling, and per-user file ownership checks.
- **Chunked uploads** with terminal progress, server-side size/index/nonce validation,
  UUID-only storage paths, atomic writes, duplicate/conflict rejection, and **resume**
  for interrupted uploads.
- **Safe downloads**: HMAC + AES-GCM verification followed by atomic replacement of the
  destination file; failed or incomplete downloads never overwrite existing files.
- **Passphrase-protected client key bundles** (PBKDF2-HMAC-SHA256 + AES-256-GCM), with
  owner-only file permissions where supported.

---

## Architecture

```
CLIENT (trusted)                           HTTPS / TLS (pinned CA)            SERVER (untrusted storage)
----------------                           ------------------------           --------------------------
plaintext file                                                                
  -> split into chunks                                                        
  -> HKDF(master_key, salt) -> enc_key, hmac_key                               
  -> AES-256-GCM(chunk, nonce, AAD) ----------------------------------------> POST /files/init
  -> HMAC-SHA256(chunk record)       ----------------------------------------> PUT /files/{id}/chunks/{i}
  -> HMAC-SHA256(ordered chunk HMACs) ---------------------------------------> PUT /files/{id}/manifest
  -> key bundle (passphrase-encrypted, local only)                            
                                                                             storage/encrypted/<uuid>/<i>.bin
  <----------------------------------------- GET /files/{id}/chunks/{i} -----  (ciphertext only)
  -> verify chunk HMAC + whole-file HMAC                                       
  -> verify AES-GCM tag, decrypt                                               
  -> atomic write to downloads/                                                
```

Metadata (`storage/metadata/<uuid>.json`) is stored separately from encrypted chunk
files. The server never receives keys, passphrases, or plaintext, and never decrypts.

---

## Windows Installation

Requires Python 3.10+ (tested on Python 3.13).

```powershell
cd C:\path\to\Encrypted_File_Transfer
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## TLS Certificate Setup

```powershell
python generate_certificates.py
```

This creates `certificates/ca.crt`, `ca.key`, `server.crt`, and `server.key`.
`ca.crt` is shared with clients; private keys are never committed (`.gitignore`).

For two computers, generate on the server with its LAN IP:

```powershell
python generate_certificates.py --host 192.168.1.10 --force
```

Copy `certificates/ca.crt` to the client computer and set `SFT_CA_BUNDLE` to its path.
See `certificates/README.md` for details.

## Configuration (quickest)

```powershell
python setup_env.py
```

This creates a gitignored `.env` with a fresh random API token matching both server
and client, and generates the local TLS certificates if missing. The key-bundle
passphrase is intentionally not stored: the client prompts for it securely with
`getpass` when uploading or downloading. To regenerate credentials and certificates:

```powershell
python setup_env.py --force
```

### Manual configuration

```powershell
copy .env.example .env
```

Generate strong tokens and a passphrase:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Edit `.env`:

| Variable | Used by | Meaning |
| --- | --- | --- |
| `SFT_API_TOKENS` | server | JSON map `{"alice": "<64-char token>"}`; multiple users supported |
| `SFT_USERNAME` | client | Username matching an entry in `SFT_API_TOKENS` |
| `SFT_API_TOKEN` | client | Matching bearer token |
| `SFT_SERVER_URL` | client | Must start with `https://`, e.g. `https://127.0.0.1:8443` |
| `SFT_CA_BUNDLE` | client | Path to `certificates/ca.crt` |
| `SFT_KEY_DIR` | client | Directory for encrypted local key bundles (`client_keys/`) |
| `SFT_KEY_PASSPHRASE` | client | Unlocks local key bundles; omit to be prompted securely at runtime |
| `SFT_STORAGE_DIR` | server | Root for `encrypted/` and `metadata/` |
| `SFT_CHUNK_SIZE` | server | 4096 to 4194304 bytes (default 1048576) |
| `SFT_MAX_FILE_BYTES` | server | Max upload size (default 100 MiB) |
| `SFT_INCOMPLETE_TTL_HOURS` | server | Age after which incomplete uploads are purged on startup |
| `SFT_TLS_CERTFILE` / `SFT_TLS_KEYFILE` | server | TLS certificate and private key |
| `SFT_HOST` / `SFT_PORT` | server | Bind address and port (default `127.0.0.1:8443`) |

> **Security tip:** Leaving `SFT_KEY_PASSPHRASE` unset causes the client to prompt with
> `getpass`, so the passphrase is never written to `.env`. Keep `.env` out of version
> control and restrict access to `client_keys/`.

## Running (two terminals)

Terminal 1 — server:

```powershell
python -m server.main
```

Terminal 2 — client:

```powershell
python -m client.main
```

Example client screen:

```
========================================
  ENCRYPTED FILE TRANSFER & STORAGE
========================================

 Server Status: CONNECTED
 Security: TLS ENABLED (CA verified)

 [1] Upload File
 [2] Download File
 [3] List Stored Files
 [4] Verify File Integrity
 [5] Delete Stored File
 [6] Exit

Select an option:
```

### Typical workflow

1. **[1] Upload File** — enter an absolute file path. The client generates a UUID,
   master key, HKDF salt, and resume token; shows chunk progress; then prints the file
   UUID. Keep the local key bundle (`client_keys/<uuid>.json`) and passphrase to decrypt.
2. **[3] List Stored Files** — shows UUID, original filename, size, chunks, and status.
3. **[4] Verify File Integrity** — enter the UUID; verifies chunk ordering, per-chunk
   HMACs, whole-file HMAC, and every AES-GCM tag without writing plaintext.
4. **[2] Download File** — enter the UUID and destination directory; the output is only
   written after all HMAC and GCM checks pass. Existing files are not overwritten
   without confirmation.
5. **[5] Delete Stored File** — deletes encrypted chunks, metadata, and local key bundle.

### Resuming interrupted uploads

If an upload is interrupted, the client keeps its encrypted key bundle with the nonces
used so far, and the server retains the chunks already received. Running **[1] Upload File**
with the same source file detects the interrupted session and offers to resume; only
missing chunks are encrypted and uploaded, with fresh nonces. Declining the resume
aborts the incomplete session on the server. Incomplete uploads older than
`SFT_INCOMPLETE_TTL_HOURS` are purged when the server starts.

---

## Server API

All `/files` endpoints require `Authorization: Bearer <token>`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Liveness check (unauthenticated) |
| POST | `/files/init` | Create or resume an upload session (`resume: true`) |
| PUT | `/files/{file_id}/chunks/{index}` | Store one encrypted chunk (idempotent) |
| GET | `/files/{file_id}/chunks` | List stored chunk indices and HMACs for resume |
| PUT | `/files/{file_id}/manifest` | Finalize upload after HMAC consistency checks |
| GET | `/files` | List metadata owned by the authenticated user |
| GET | `/files/{file_id}` | Get manifest of a completed file |
| GET | `/files/{file_id}/chunks/{index}` | Download one encrypted chunk |
| DELETE | `/files/{file_id}` | Delete an owned file |
| POST | `/files/{file_id}/abort` | Clean up an incomplete upload |

OpenAPI docs are disabled in production to reduce exposed surface.

---

## Testing

```powershell
python -m compileall -q client server security generate_certificates.py
python -m pytest -q
```

Verified on this machine: **30 passed**, including:

- AES-256-GCM roundtrip, wrong key, modified ciphertext/tag, AAD binding, 500 unique
  nonces, HKDF key separation.
- HMAC-SHA256 chunk verification failures and whole-file HMAC reordering detection.
- Passphrase-protected key bundle roundtrip, wrong passphrase, tampered bundle.
- Storage duplicate UUID, traversal attempts, chunk bounds, nonce reuse, idempotency,
  finalize validation, incomplete-upload cleanup.
- HTTP authentication, throttling, cross-user denial, invalid UUIDs, oversized uploads.
- Full upload/download/verify flow, 150 KiB / 38-chunk transfer, tampered ciphertext
  and metadata detection, destination preservation, and interrupted-upload resume.
- Real HTTPS Uvicorn server with generated CA, successful transfer, and rejection of a
  certificate from an untrusted CA.

---

## Limitations

See `THREAT_MODEL.md` for the full threat analysis and remaining limitations. Key points:

- The server cannot verify HMACs or AES-GCM tags at upload time because it has no keys;
  integrity verification is performed by the client before decryption.
- Original filenames are visible in server metadata (contents are encrypted).
- The local key bundle is a secret: losing it or its passphrase makes stored files
  irrecoverable; exposing both lets an attacker decrypt downloaded ciphertext.
- Authentication failure throttling is in-memory and per client IP (not distributed).
- The self-signed local CA is intended for development/LAN demonstration; production
  deployments should use a properly managed CA and certificate lifecycle.

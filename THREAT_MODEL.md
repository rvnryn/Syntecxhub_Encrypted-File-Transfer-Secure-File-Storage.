# Threat Model & Mitigations

Scope: a Python client and FastAPI server communicating over HTTPS, initially on one
Windows machine and later across a LAN. The server is treated as **untrusted storage**:
it must never see plaintext or decryption keys. The client is trusted, but its local key
bundles are sensitive at rest.

---

## 1. Man-in-the-middle (MITM) attacks

- **Threat:** An attacker on the network intercepts or substitutes the server to steal
  bearer tokens or modify encrypted chunks.
- **Impact:** Unauthorized access, token theft, or corrupted downloads.
- **Mitigation:** Uvicorn serves HTTPS only; server startup refuses to run without TLS
  certificate/key files. The client builds an `ssl.create_default_context(cafile=...)`
  from `SFT_CA_BUNDLE`, enforces `https://`, and never uses `verify=False`. HSTS and
  `no-store` headers are set. Server certificates include SANs for `localhost` and
  `127.0.0.1` (plus any configured LAN host).
- **Remaining limitation:** Trust rests on protecting `ca.key` and distributing the
  correct `ca.crt`. On a multi-machine deployment, a compromised CA or mis-issued
  certificate defeats TLS authentication. Certificate pinning and a managed PKI are
  not implemented.
- **Verified by:** `tests/test_tls_integration.py` (real TLS transfer succeeds with the
  correct CA and fails with an untrusted CA); `tests/test_api.py` (security headers).

## 2. Network eavesdropping

- **Threat:** Passive observation of traffic reveals file contents or credentials.
- **Impact:** Confidentiality loss of files and API tokens.
- **Mitigation:** TLS encrypts the transport; additionally, file bytes are encrypted
  client-side with AES-256-GCM before transmission, so TLS termination at a proxy still
  does not expose plaintext. Bearer tokens travel only inside TLS.
- **Remaining limitation:** Traffic size, timing, file UUIDs, and original filenames
  (in metadata) remain observable to someone who can inspect TLS metadata or server data.
- **Verified by:** `tests/test_encryption.py`, `tests/test_client_flow.py`, TLS integration test.

## 3. Unauthorized file access

- **Threat:** Another user or anonymous client reads, modifies, or deletes someone
  else's stored files.
- **Impact:** Data loss or exposure of ciphertext/metadata.
- **Mitigation:** All `/files` routes require `Authorization: Bearer <token>`. Tokens come
  from `SFT_API_TOKENS` in the environment (never hardcoded), are at least 32 characters,
  and are compared with `hmac.compare_digest` across all configured users. Metadata records
  an `owner`, and every storage operation checks ownership; non-owners receive a generic
  404 so file existence is not disclosed. Failures are throttled per client host.
- **Remaining limitation:** Tokens are long-lived shared secrets with no rotation,
  expiry, or revocation list. Throttling is in-memory and per IP, so it is ineffective
  against distributed attacks or across server restarts. No password hashing is needed
  because credentials are high-entropy random tokens, not user-chosen passwords.
- **Verified by:** `tests/test_api.py` (unauthorized, throttling, cross-user denial).

## 4. File tampering

- **Threat:** An attacker modifies stored ciphertext, nonces, chunk order, or metadata
  to corrupt or substitute downloaded files.
- **Impact:** Silent data corruption or malicious plaintext delivered to the user.
- **Mitigation:** Two client-side layers, both verified **before** decryption or writing
  output:
  1. **AES-256-GCM** authenticates each chunk with canonical AAD binding `file_id`,
     `chunk_index`, and `total_chunks`. Wrong keys, modified ciphertext/tags, or chunk
     swapping raise `InvalidTag` and abort.
  2. **HMAC-SHA256** using a separate HKDF-derived key covers each chunk record
     (`file_id || index || nonce || ciphertext`) and an order-sensitive whole-file HMAC
     over the ordered chunk HMACs. The client also compares the server's file HMAC with
     its cached value from upload.
  Downloads write to a `.part` temp file and atomically replace the target only after
  every check succeeds; partial/bad downloads cannot overwrite existing files.
- **Remaining limitation:** The server cannot detect a malicious *uploader* sending
  arbitrary authenticated ciphertext (it has no keys). Integrity guarantees that what
  is downloaded matches what the authorized uploader produced, not that the content is
  semantically benign. Malware scanning is out of scope.
- **Verified by:** `tests/test_encryption.py`, `tests/test_integrity.py`,
  `tests/test_client_flow.py` (tampered ciphertext and tampered metadata, existing file
  preserved, no leftover `.part` files).

## 5. Encryption key exposure

- **Threat:** Keys leak to the server, logs, disk, or another local user.
- **Impact:** Complete loss of confidentiality for affected files.
- **Mitigation:** A random 32-byte master key is generated per file on the client and
  never transmitted. HKDF-SHA256 with distinct `info` labels derives independent AES
  and HMAC keys. The master key is stored only in a client key bundle encrypted with
  PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM under a passphrase (supplied via
  `getpass` or environment), with owner-only file permissions attempted via `os.chmod`
  and Windows `icacls`. Error messages and logs never contain keys, tokens, or
  passphrases; Uvicorn access logging is disabled.
- **Remaining limitation:** A compromised client process or a stolen key bundle plus
  passphrase exposes the file keys. Windows `icacls` restriction is best-effort; if it
  fails, the passphrase encryption remains the protection. If the user loses the bundle
  or passphrase, the file cannot be recovered (there is no key escrow).
- **Verified by:** `tests/test_key_manager.py`, `tests/test_encryption.py`,
  `tests/test_client_flow.py` (server stores no plaintext or keys).

## 6. Nonce reuse

- **Threat:** Reusing an AES-GCM nonce with the same key destroys confidentiality and
  can reveal the authentication subkey.
- **Impact:** Catastrophic confidentiality/authenticity failure.
- **Mitigation:** Every chunk encryption requests a fresh 96-bit nonce from
  `secrets.token_bytes(12)` and records it in a `NonceRegistry` that rejects duplicates.
  The used-nonce list is persisted in the encrypted key bundle so resume across process
  restarts cannot reuse a nonce. The server additionally rejects a nonce reused by a
  different chunk or different content for the same file.
- **Remaining limitation:** The registry is per file/session, not global across files;
  however every file uses an independent random master key, so keys are never shared
  between files. Random 96-bit nonces plus the registry make collision negligible.
- **Verified by:** `tests/test_encryption.py` (500 unique nonces, `NonceReuseError`),
  `tests/test_key_manager.py` (persistence), `tests/test_storage.py` (server rejection),
  `tests/test_client_flow.py` (resume creates 3 distinct nonces for 3 chunks).

## 7. Directory traversal and unsafe file access

- **Threat:** A client supplies `../../` in a filename or file ID to read or overwrite
  arbitrary server files.
- **Impact:** Arbitrary file disclosure or destruction on the server.
- **Mitigation:** Server paths are derived solely from canonical lowercase UUIDs and
  integer chunk indices. `validate_uuid` rejects anything not matching `str(uuid.UUID(x))`;
  `sanitize_filename` rejects path separators, control characters, `.`/`..`, and overlength
  names. `ensure_within` resolves paths and verifies they remain inside the storage root.
  Atomic writes use unpredictable temp filenames. Client downloads also sanitize the
  filename and verify the destination stays inside the chosen directory.
- **Remaining limitation:** A server-side filesystem compromise or a malicious process
  running with the server's OS account is outside the application trust boundary.
- **Verified by:** `tests/test_storage.py`, `tests/test_api.py` (encoded traversal in
  paths and filenames).

## 8. Replay and duplicate upload attempts

- **Threat:** Re-sending an upload initialization or chunk to hijack a UUID, overwrite
  data, or create conflicting file identifiers.
- **Impact:** Data corruption, session hijacking, or storage exhaustion.
- **Mitigation:** File IDs are client-generated UUIDv4. `POST /files/init` rejects
  duplicates with 409 unless `resume: true` is supplied with the matching owner,
  `SHA-256(resume_token)` (stored hashed, never plaintext), filename, size, chunk size,
  and chunk count. Chunk uploads are idempotent only for byte-identical data; any
  differing chunk at an existing index or reused nonce is rejected with 409. Completed
  uploads cannot be modified; manifest finalization requires all chunk HMACs to match
  stored values.
- **Remaining limitation:** An authenticated user can intentionally create many new
  upload sessions (up to `SFT_MAX_FILE_BYTES` each) until disk fills; OS-level quotas
  and monitoring are recommended for real deployments.
- **Verified by:** `tests/test_storage.py`, `tests/test_api.py`,
  `tests/test_client_flow.py` (resume flow).

## 9. Interrupted file transfers

- **Threat:** Network failure, process termination, or Ctrl+C mid-upload leaves partial
  or inconsistent data.
- **Impact:** Wasted storage, unusable files, or accidental overwrite on retry.
- **Mitigation:** The client persists its key bundle (nonces, chunk HMACs, status) during
  upload and on interruption. The server exposes stored chunk indices/HMACs for resume;
  the client sends only missing chunks with fresh nonces, then finalizes the manifest.
  Incomplete sessions are excluded from downloads, can be explicitly aborted
  (`POST /files/{id}/abort`), and are purged after `SFT_INCOMPLETE_TTL_HOURS` on server
  startup. All file writes (chunks, metadata, key bundles, downloads) are atomic.
- **Remaining limitation:** Cleanup runs at server startup, not on a background timer;
  a server left running for weeks accumulates incomplete sessions until restart.
- **Verified by:** `tests/test_client_flow.py` (interrupted upload resumed with 2/3
  chunks pre-uploaded, unique nonces, exact plaintext recovered), `tests/test_storage.py`
  (cleanup).

## 10. Malicious or oversized file uploads

- **Threat:** An authenticated client sends huge files, invalid chunk sizes, malformed
  base64, or extreme chunk counts to exhaust CPU, memory, or disk.
- **Impact:** Denial of service.
- **Mitigation:** Pydantic bounds request fields; `ServerConfig.from_env` enforces
  `SFT_CHUNK_SIZE` (4 KiB–4 MiB), `SFT_MAX_FILE_BYTES` (default 100 MiB, hard cap
  256 MiB), and validates `total_chunks == ceil(size/chunk_size)` and `total_chunks <=
  max_chunks`. Each chunk's decoded length must exactly equal the expected plaintext
  length plus the 16-byte GCM tag. Base64 is decoded with `validate=True`, nonces are
  12 bytes, HMACs are 32 bytes, and auth failures are rate-limited. FastAPI docs are
  disabled.
- **Remaining limitation:** Authenticated users can still upload many valid files up to
  the configured limit; reverse-proxy rate limiting and disk quotas provide additional
  defense. `PBKDF2` on the client is CPU-intensive by design (local only).
- **Verified by:** `tests/test_api.py` (oversized file), `tests/test_storage.py` (chunk
  length, nonce/HMAC length, index bounds), `tests/test_client_flow.py` (38-chunk file).

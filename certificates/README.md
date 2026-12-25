# TLS Certificates

This directory holds local development certificates. None of the `.crt`, `.key`,
or `.pem` files are committed to Git (see `.gitignore`).

Generate a local CA and a server certificate with:

```powershell
python generate_certificates.py
```

For a server accessed from another computer on your LAN, include its IP or DNS name:

```powershell
python generate_certificates.py --host 192.168.1.10 --force
```

Files created:

| File | Purpose | Share? |
| --- | --- | --- |
| `ca.crt` | Local CA certificate trusted by the client (`SFT_CA_BUNDLE`) | Yes, distribute to clients |
| `ca.key` | CA private key used to sign the server certificate | **No** — keep offline/private |
| `server.crt` | Server TLS certificate (SAN: `localhost`, `127.0.0.1`, `::1`, plus `--host`) | Yes, public |
| `server.key` | Server TLS private key | **No** — server only |

The client never disables TLS verification. It loads `ca.crt` into an explicit
SSL context; a certificate from another CA or an incorrect hostname/IP is rejected.

For a real deployment, replace the self-signed local CA with certificates issued
by a trusted CA whose name matches the server's public hostname.

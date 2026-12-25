"""Terminal interface for Encrypted File Transfer & Storage."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Callable

from client.api import ApiClient, ApiError
from client.config import ClientConfig, ClientConfigError
from client.downloader import DownloadError, IntegrityError, download_file, verify_all_authentication
from client.uploader import UploadError, bundle_path, find_resumable_bundle, upload_file
from security.key_manager import KeyManagerError, load_key_bundle, resolve_passphrase

BANNER = "=" * 40 + "\n  ENCRYPTED FILE TRANSFER & STORAGE\n" + "=" * 40


def _human_size(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} GB"


def make_progress_callback(label: str) -> Callable[[int, int], None]:
    """Return a terminal progress-bar printer for chunked transfers."""

    def _print(done: int, total: int) -> None:
        percent = 100.0 * done / max(total, 1)
        filled = int(percent / 5)
        bar = "#" * filled + "-" * (20 - filled)
        print(
            f"\r  {label}: [{bar}] {percent:5.1f}%  "
            f"({_human_size(done)} / {_human_size(total)})",
            end="",
            flush=True,
        )
        if done >= total:
            print()

    return _print


def _prompt_file_id() -> str | None:
    raw = input("Enter file UUID: ").strip()
    try:
        return str(uuid.UUID(raw))
    except ValueError:
        print("[ERROR] Invalid file UUID.")
        return None


def _load_local_bundle(key_dir: Path, file_id: str, passphrase: str) -> Any:
    path = bundle_path(key_dir, file_id)
    if not path.is_file():
        raise KeyManagerError("Local decryption key not found for this file UUID")
    return load_key_bundle(path, passphrase)


def _handle_upload(api: ApiClient, config: ClientConfig, passphrase: str) -> None:
    print("\n--- Upload File ---")
    raw_path = input("Enter full file path: ").strip().strip('"')
    if not raw_path:
        print("[ERROR] No file path provided.")
        return
    source = Path(raw_path).expanduser()
    if not source.is_file():
        print("[ERROR] File not found or not a regular file.")
        return

    bundle = find_resumable_bundle(source, config.key_dir, passphrase)
    if bundle is not None:
        answer = input(
            f"Interrupted upload found (ID: {bundle.file_id}, "
            f"{len(bundle.chunk_hmacs)}/{bundle.total_chunks} chunks). Resume? [Y/n]: "
        ).strip().lower()
        if answer in {"n", "no"}:
            try:
                api.abort_upload(bundle.file_id)
                print("  Previous incomplete upload cleaned up on server.")
            except ApiError:
                print("  Could not clean up previous incomplete upload; it will expire automatically.")
            bundle = None

    try:
        result = upload_file(
            api,
            source,
            config.key_dir,
            passphrase,
            bundle=bundle,
            progress_callback=make_progress_callback("Upload"),
        )
    except (UploadError, ApiError, OSError, ValueError) as exc:
        print(f"[ERROR] Upload failed: {exc}")
        return

    print("  AES-256-GCM: ENCRYPTED  |  HMAC-SHA256: SIGNED  |  Keys: CLIENT ONLY")
    print(f"[SUCCESS] Uploaded '{result['original_filename']}' as ID {result['file_id']}")
    print("  Keep your local key bundle and passphrase to decrypt this file later.")


def _handle_download(api: ApiClient, config: ClientConfig, passphrase: str) -> None:
    print("\n--- Download File ---")
    file_id = _prompt_file_id()
    if file_id is None:
        return
    try:
        bundle = _load_local_bundle(config.key_dir, file_id, passphrase)
    except KeyManagerError as exc:
        print(f"[ERROR] {exc}")
        return

    raw_dir = input(f"Save to directory [Enter = {config.download_dir}]: ").strip().strip('"')
    dest_dir = Path(raw_dir).expanduser() if raw_dir else config.download_dir
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        target = (dest_dir / bundle.original_filename).resolve()
        if not target.is_relative_to(dest_dir.resolve()):
            raise DownloadError("Unsafe destination path")
        overwrite = False
        if target.exists():
            answer = input(f"'{target.name}' already exists. Overwrite? [y/N]: ").strip().lower()
            overwrite = answer in {"y", "yes"}
        result = download_file(
            api,
            dest_dir,
            bundle,
            overwrite=overwrite,
            progress_callback=make_progress_callback("Verify/Decrypt"),
        )
    except (DownloadError, IntegrityError, ApiError, KeyManagerError, OSError, ValueError) as exc:
        print(f"[ERROR] Download aborted: {exc}")
        return

    print("  HMAC-SHA256 (chunks + file): VERIFIED")
    print("  AES-GCM authentication tags: VERIFIED")
    print(f"[SUCCESS] Saved to: {result['output_path']}")


def _handle_list(api: ApiClient) -> None:
    print("\n--- Stored Files ---")
    try:
        files = api.list_files()
    except ApiError as exc:
        print(f"[ERROR] {exc}")
        return
    if not files:
        print("  No stored files found for your account.")
        return
    print(f"  {'FILE ID':<38} {'FILENAME':<26} {'SIZE':>10} {'CHUNKS':>7}  STATUS")
    print("  " + "-" * 96)
    for item in files:
        print(
            f"  {item['file_id']:<38} {item['original_filename'][:26]:<26} "
            f"{_human_size(item['plaintext_size']):>10} {item['total_chunks']:>7}  {item['status']}"
        )


def _handle_verify(api: ApiClient, config: ClientConfig, passphrase: str) -> None:
    print("\n--- Verify File Integrity ---")
    file_id = _prompt_file_id()
    if file_id is None:
        return
    try:
        bundle = _load_local_bundle(config.key_dir, file_id, passphrase)
        result = verify_all_authentication(
            api, bundle, progress_callback=make_progress_callback("HMAC Check")
        )
    except (IntegrityError, ApiError, KeyManagerError, ValueError) as exc:
        print(f"[ERROR] Integrity verification FAILED: {exc}")
        return
    print(f"  File ID:            {result['file_id']}")
    print(f"  Chunk ordering:     OK ({result['total_chunks']} chunks)")
    print(f"  Per-chunk HMAC:     OK")
    print(f"  Whole-file HMAC:    OK")
    print(f"  AES-GCM tags:       OK")
    print("[SUCCESS] File integrity verified; no tampering detected.")


def _handle_delete(api: ApiClient, config: ClientConfig) -> None:
    print("\n--- Delete Stored File ---")
    file_id = _prompt_file_id()
    if file_id is None:
        return
    answer = input("Permanently delete this encrypted file from the server? [y/N]: ").strip().lower()
    if answer not in {"y", "yes"}:
        print("  Deletion cancelled.")
        return
    try:
        api.delete_file(file_id)
    except ApiError as exc:
        print(f"[ERROR] {exc}")
        return
    key_path = bundle_path(config.key_dir, file_id)
    if key_path.is_file():
        key_path.unlink(missing_ok=True)
        print("  Local key bundle removed.")
    print("[SUCCESS] Encrypted file and metadata deleted.")


def _print_menu(connected: bool) -> None:
    print("\n" + BANNER)
    print()
    print(f" Server Status: {'CONNECTED' if connected else 'OFFLINE'}")
    print(" Security: TLS ENABLED (CA verified)")
    print()
    print(" [1] Upload File")
    print(" [2] Download File")
    print(" [3] List Stored Files")
    print(" [4] Verify File Integrity")
    print(" [5] Delete Stored File")
    print(" [6] Exit")
    print()


def run_cli() -> int:
    """Run the interactive terminal application."""
    try:
        config = ClientConfig.from_env()
    except ClientConfigError as exc:
        print(f"[ERROR] Client configuration: {exc}")
        return 1

    try:
        api = ApiClient(
            base_url=config.server_url,
            api_token=config.api_token,
            ca_bundle=config.ca_bundle,
        )
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        return 1

    passphrase: str | None = config.passphrase
    with api:
        try:
            api.health()
            connected = True
        except ApiError:
            connected = False
        if not connected:
            print("[WARNING] Cannot reach the server. Check TLS certificates and server status.")

        while True:
            _print_menu(connected)
            try:
                choice = input("Select an option: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nExiting.")
                return 0
            if choice == "1":
                if passphrase is None:
                    passphrase = resolve_passphrase()
                _handle_upload(api, config, passphrase)
            elif choice == "2":
                if passphrase is None:
                    passphrase = resolve_passphrase()
                _handle_download(api, config, passphrase)
            elif choice == "3":
                _handle_list(api)
            elif choice == "4":
                if passphrase is None:
                    passphrase = resolve_passphrase()
                _handle_verify(api, config, passphrase)
            elif choice == "5":
                _handle_delete(api, config)
            elif choice == "6":
                print("Goodbye.")
                return 0
            else:
                print("[ERROR] Invalid option. Choose 1-6.")
            try:
                api.health()
                connected = True
            except ApiError:
                connected = False


if __name__ == "__main__":
    raise SystemExit(run_cli())

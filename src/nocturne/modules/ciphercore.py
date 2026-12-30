"""CIPHERCORE - local cryptographic utilities."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import string
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

MAGIC = b"NOCTURNE1"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
PBKDF2_ITERATIONS = 200_000


def generate_password(length: int = 20, use_symbols: bool = True) -> str:
    """Generate a secure random password.

    Ensures at least one character from each selected category when length allows.
    """
    if length < 8:
        raise ValueError("Password length must be at least 8")
    if length > 256:
        raise ValueError("Password length must be 256 or less")

    lowers = string.ascii_lowercase
    uppers = string.ascii_uppercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+[]{}:,.?/"

    categories = [lowers, uppers, digits]
    if use_symbols:
        categories.append(symbols)

    alphabet = "".join(categories)
    password_chars: list[str] = [secrets.choice(cat) for cat in categories]
    remaining = length - len(password_chars)
    password_chars.extend(secrets.choice(alphabet) for _ in range(max(0, remaining)))
    # Shuffle securely
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]
    return "".join(password_chars[:length])


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 hash of a file."""
    file_path = Path(path)
    if not file_path.exists() or not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_file_integrity(path: str | Path, expected_hash: str) -> dict[str, Any]:
    """Verify a file's SHA-256 hash against an expected value."""
    actual = sha256_file(path)
    normalized_expected = expected_hash.strip().lower()
    normalized_actual = actual.lower()
    return {
        "path": str(Path(path)),
        "expected": normalized_expected,
        "actual": normalized_actual,
        "match": normalized_actual == normalized_expected,
    }


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise ValueError("Passphrase cannot be empty")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def _safe_output_path(src: Path, default_suffix: str, output: str | Path | None) -> Path:
    out = Path(output) if output else src.with_name(src.name + default_suffix)
    if out.exists():
        raise FileExistsError(f"Output file already exists: {out}")
    if out.resolve() == src.resolve():
        raise ValueError("Output path must not be the same as the input file")
    return out


def encrypt_file(path: str | Path, passphrase: str, output: str | Path | None = None) -> dict[str, Any]:
    """Encrypt a file with AES-256-GCM using a passphrase-derived key.

    Never overwrites the original file. Writes to a new file.
    Format: MAGIC + salt + nonce + ciphertext
    """
    src = Path(path)
    if not src.exists() or not src.is_file():
        raise FileNotFoundError(f"File not found: {src}")

    out = _safe_output_path(src, ".enc", output)
    plaintext = src.read_bytes()

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = _derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    payload = MAGIC + salt + nonce + ciphertext
    # Write atomically-ish: create new file only
    with out.open("xb") as f:
        f.write(payload)

    return {
        "input": str(src),
        "output": str(out),
        "size_bytes": len(payload),
        "algorithm": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
    }


def decrypt_file(path: str | Path, passphrase: str, output: str | Path | None = None) -> dict[str, Any]:
    """Decrypt a file produced by encrypt_file.

    Never overwrites existing output files.
    """
    src = Path(path)
    if not src.exists() or not src.is_file():
        raise FileNotFoundError(f"File not found: {src}")

    blob = src.read_bytes()
    header_len = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if len(blob) < header_len + 16:
        raise ValueError("Encrypted file is too small or malformed")
    if not blob.startswith(MAGIC):
        raise ValueError("Not a NOCTURNE encrypted file (missing magic header)")

    salt_start = len(MAGIC)
    nonce_start = salt_start + SALT_SIZE
    ct_start = nonce_start + NONCE_SIZE
    salt = blob[salt_start:nonce_start]
    nonce = blob[nonce_start:ct_start]
    ciphertext = blob[ct_start:]

    key = _derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as exc:  # noqa: BLE001 - cryptography raises generic InvalidTag
        raise ValueError("Decryption failed (wrong passphrase or corrupted file)") from exc

    # Default output: strip .enc if present, else append .dec
    if output:
        out = Path(output)
    elif src.suffix == ".enc":
        out = src.with_suffix("")
        if out == src:
            out = src.with_name(src.name + ".dec")
    else:
        out = src.with_name(src.name + ".dec")

    if out.exists():
        raise FileExistsError(f"Output file already exists: {out}")
    if out.resolve() == src.resolve():
        raise ValueError("Output path must not be the same as the input file")

    with out.open("xb") as f:
        f.write(plaintext)

    return {
        "input": str(src),
        "output": str(out),
        "size_bytes": len(plaintext),
        "algorithm": "AES-256-GCM",
    }


def hash_text_sha256(text: str) -> str:
    """Convenience helper for hashing text (used by tests/UI)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def encode_secret_hint(secret: str) -> str:
    """Return a non-reversible hint for display (never expose full secret)."""
    if not secret:
        return ""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:2]}{'*' * (len(secret) - 4)}{secret[-2:]}"

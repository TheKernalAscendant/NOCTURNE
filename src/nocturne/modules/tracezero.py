"""TRACEZERO - metadata inspection and secret exposure checks."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

# Secret patterns (best-effort, local-only). Keep conservative to reduce noise.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("OpenAI Key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    (
        "Generic API Secret",
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{8,})['\"]"
        ),
    ),
]

TEXT_EXTENSIONS = {
    ".txt", ".md", ".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".sh", ".bash", ".zsh", ".fish", ".service", ".xml", ".html", ".css", ".sql", ".go", ".rs",
    ".java", ".c", ".h", ".cpp", ".hpp", ".rb", ".php", ".pl", ".tf", ".properties",
}

SKIP_DIR_NAMES = {".git", ".venv", "venv", "__pycache__", "node_modules", ".mypy_cache", ".pytest_cache", "dist", "build"}
MAX_SCAN_FILE_SIZE = 1024 * 1024  # 1 MiB


def _is_probably_text(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTENSIONS or path.name in {".env", ".gitignore"}:
        return True
    try:
        with path.open("rb") as f:
            chunk = f.read(1024)
    except OSError:
        return False
    if not chunk:
        return True
    if b"\x00" in chunk:
        return False
    # Heuristic: mostly printable/whitespace
    textish = sum(1 for b in chunk if 32 <= b <= 126 or b in (9, 10, 13))
    return (textish / len(chunk)) > 0.85


def redact_secret(value: str) -> str:
    """Redact a secret for safe display."""
    if len(value) <= 8:
        return "[REDACTED]"
    return f"{value[:3]}...[REDACTED]...{value[-2:]}"


def inspect_metadata(path: str | Path) -> dict[str, Any]:
    """Inspect basic metadata for an image/document/file.

    This is a safe, dependency-free inspector. It extracts structural metadata
    where easy (PNG/JPEG/PDF) and always returns filesystem metadata.
    """
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")

    st = p.stat()
    info: dict[str, Any] = {
        "path": str(p),
        "name": p.name,
        "suffix": p.suffix.lower(),
        "size_bytes": st.st_size,
        "mode": stat.filemode(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "modified": st.st_mtime,
        "details": {},
        "warnings": [],
    }

    try:
        with p.open("rb") as f:
            head = f.read(64 * 1024)
    except OSError as exc:
        info["warnings"].append(f"Could not read file: {exc}")
        return info

    suffix = p.suffix.lower()
    details: dict[str, Any] = {}
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        details["format"] = "PNG"
        details.update(_parse_png_chunks(head))
    elif head.startswith(b"\xff\xd8\xff"):
        details["format"] = "JPEG"
        details.update(_parse_jpeg_segments(head))
    elif head.startswith(b"%PDF-"):
        details["format"] = "PDF"
        details.update(_parse_pdf_info(head))
    else:
        details["format"] = suffix.lstrip(".").upper() or "UNKNOWN"

    info["details"] = details
    # Flag potentially sensitive metadata fields
    sensitive_keys = {"Author", "Creator", "Producer", "GPS", "comment", "CreationDate", "ModDate"}
    found = [k for k in details.keys() if k in sensitive_keys]
    if found:
        info["warnings"].append(f"Metadata fields present: {', '.join(found)}")
    return info


def _parse_png_chunks(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    # PNG signature is 8 bytes
    pos = 8
    text_keys: dict[str, str] = {}
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos : pos + 4], "big")
        ctype = data[pos + 4 : pos + 8].decode("latin1", errors="ignore")
        chunk_start = pos + 8
        chunk_end = chunk_start + length
        if chunk_end > len(data):
            break
        chunk = data[chunk_start:chunk_end]
        if ctype == "IHDR" and length >= 13:
            out["width"] = int.from_bytes(chunk[0:4], "big")
            out["height"] = int.from_bytes(chunk[4:8], "big")
            out["bit_depth"] = chunk[8]
            out["color_type"] = chunk[9]
        elif ctype in {"tEXt", "iTXt", "zTXt"}:
            # tEXt: keyword\0text
            try:
                if ctype == "tEXt":
                    key, _, value = chunk.partition(b"\x00")
                    text_keys[key.decode("latin1", errors="ignore")] = value.decode("latin1", errors="ignore")[:200]
                elif ctype == "iTXt":
                    # keyword\0compression\0method\0lang\0translated\0text
                    parts = chunk.split(b"\x00", 5)
                    if len(parts) >= 6:
                        key = parts[0].decode("latin1", errors="ignore")
                        value = parts[5].decode("utf-8", errors="ignore")
                        text_keys[key] = value[:200]
                else:
                    key, _, _ = chunk.partition(b"\x00")
                    text_keys[key.decode("latin1", errors="ignore")] = "[compressed metadata]"
            except Exception:
                pass
        elif ctype == "IEND":
            break
        pos = chunk_end + 4  # skip CRC
    if text_keys:
        out["text_metadata"] = text_keys
    return out


def _parse_jpeg_segments(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    pos = 2  # skip SOI
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]
        # SOS or EOI
        if marker in (0xDA, 0xD9):
            break
        if pos + 4 > len(data):
            break
        seglen = int.from_bytes(data[pos + 2 : pos + 4], "big")
        if seglen < 2:
            break
        seg = data[pos + 4 : pos + 2 + seglen]
        # APP1 Exif
        if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            out["exif_present"] = True
            # Lightweight scan for common ASCII tags
            for tag in (b"Make", b"Model", b"DateTime", b"GPS"):
                if tag in seg:
                    out.setdefault("exif_hints", []).append(tag.decode("ascii"))
        # COM comment
        if marker == 0xFE:
            try:
                comment = seg.decode("utf-8", errors="ignore").strip()
                if comment:
                    out["comment"] = comment[:200]
            except Exception:
                pass
        pos += 2 + seglen
    out.setdefault("exif_present", False)
    return out


def _parse_pdf_info(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    # Very lightweight PDF info scan (not a full parser)
    text = data.decode("latin1", errors="ignore")
    for key in ("Author", "Creator", "Producer", "CreationDate", "ModDate", "Title"):
        m = re.search(rf"/{key}\s*\(([^)]{{0,200}})\)", text)
        if m:
            out[key] = m.group(1)
    # count pages naively
    pages = len(re.findall(r"/Type\s*/Page[^s]", text))
    if pages:
        out["pages"] = pages
    return out


def find_exposed_secrets(
    root: str | Path,
    max_files: int = 500,
    max_file_size: int = MAX_SCAN_FILE_SIZE,
) -> list[dict[str, Any]]:
    """Scan a directory tree for exposed secrets.

    Returns redacted findings only (no raw secrets).
    """
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(f"Directory not found: {root_path}")
    if not root_path.is_dir():
        raise NotADirectoryError(f"Not a directory: {root_path}")

    findings: list[dict[str, Any]] = []
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES and not d.startswith(".git")]
        for name in filenames:
            if scanned >= max_files:
                return findings
            p = Path(dirpath) / name
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                st = p.stat()
                if st.st_size > max_file_size:
                    continue
                if not _is_probably_text(p):
                    continue
                content = p.read_text(encoding="utf-8", errors="ignore")
            except (OSError, UnicodeError):
                continue
            scanned += 1
            for label, pattern in SECRET_PATTERNS:
                for match in pattern.finditer(content):
                    raw = match.group(0)
                    # For generic pattern, redact the captured value portion if present
                    secret_value = match.group(2) if match.lastindex and match.lastindex >= 2 else raw
                    line_no = content.count("\n", 0, match.start()) + 1
                    findings.append(
                        {
                            "file": str(p),
                            "line": line_no,
                            "type": label,
                            "redacted": redact_secret(secret_value),
                        }
                    )
                    if len(findings) >= 200:
                        return findings
    return findings


def check_sensitive_permissions(root: str | Path, max_files: int = 500) -> list[dict[str, Any]]:
    """Check for overly permissive permissions on sensitive-looking files."""
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(f"Directory not found: {root_path}")
    if not root_path.is_dir():
        raise NotADirectoryError(f"Not a directory: {root_path}")

    sensitive_name_patterns = (
        ".env", "id_rsa", "id_ed25519", ".pem", ".key", "secret", "credentials", ".p12", ".kdbx"
    )
    issues: list[dict[str, Any]] = []
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for name in filenames:
            if scanned >= max_files:
                return issues
            p = Path(dirpath) / name
            lname = name.lower()
            if not any(pat in lname for pat in sensitive_name_patterns):
                continue
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                st = p.stat()
            except OSError:
                continue
            scanned += 1
            mode = st.st_mode
            world_readable = bool(mode & stat.S_IROTH)
            world_writable = bool(mode & stat.S_IWOTH)
            group_readable = bool(mode & stat.S_IRGRP)
            group_writable = bool(mode & stat.S_IWGRP)
            if world_readable or world_writable or group_writable or (group_readable and "id_" in lname):
                reasons = []
                if world_readable:
                    reasons.append("world-readable")
                if world_writable:
                    reasons.append("world-writable")
                if group_writable:
                    reasons.append("group-writable")
                if group_readable and "id_" in lname:
                    reasons.append("group-readable private key")
                issues.append(
                    {
                        "file": str(p),
                        "mode": stat.filemode(mode),
                        "issue": ", ".join(reasons),
                    }
                )
    return issues


def redact_file_secrets(path: str | Path, max_replacements: int = 200) -> dict[str, Any]:
    """Redact discovered secrets in a file in-place.

    Only replaces matched secret patterns with "[REDACTED]". This is an explicit
    user action in the UI/CLI; it does not run automatically.
    """
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    try:
        content = p.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        raise OSError(f"Could not read file: {exc}") from exc

    new_content = content
    total = 0
    for _label, pattern in SECRET_PATTERNS:
        # Replace full match; for generic pattern this redacts the whole assignment match.
        new_content, count = pattern.subn("[REDACTED]", new_content, count=max_replacements)
        total += count
        if total >= max_replacements:
            break

    if total > 0 and new_content != content:
        p.write_text(new_content, encoding="utf-8")
    return {"file": str(p), "replacements": total, "changed": total > 0}

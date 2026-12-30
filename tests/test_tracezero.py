import os
from pathlib import Path

from nocturne.modules import tracezero


def test_find_exposed_secrets_redacts(tmp_path: Path):
    f = tmp_path / "config.txt"
    f.write_text("AWS key = AKIA1234567890ABCDEF\n", encoding="utf-8")
    findings = tracezero.find_exposed_secrets(tmp_path)
    assert findings
    assert any(item["type"] == "AWS Access Key" for item in findings)
    # Must not expose the full secret
    assert all("AKIA1234567890ABCDEF" not in item["redacted"] for item in findings)
    assert all("REDACTED" in item["redacted"] for item in findings)


def test_check_sensitive_permissions(tmp_path: Path):
    secret = tmp_path / ".env"
    secret.write_text("TOKEN=abc\n", encoding="utf-8")
    os.chmod(secret, 0o644)
    issues = tracezero.check_sensitive_permissions(tmp_path)
    assert any(i["file"].endswith(".env") for i in issues)


def test_redact_file_secrets(tmp_path: Path):
    f = tmp_path / "leak.txt"
    original = "token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcd1234\n"
    f.write_text(original, encoding="utf-8")
    result = tracezero.redact_file_secrets(f)
    assert result["changed"] is True
    assert result["replacements"] >= 1
    content = f.read_text(encoding="utf-8")
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcd1234" not in content
    assert "[REDACTED]" in content


def test_inspect_metadata_png(tmp_path: Path):
    # Minimal PNG header + IHDR chunk
    def chunk(ctype: bytes, data: bytes) -> bytes:
        import zlib, struct
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", b"\x00\x00\x00\x10\x00\x00\x00\x20\x08\x02\x00\x00\x00") + chunk(b"IEND", b"")
    p = tmp_path / "img.png"
    p.write_bytes(png)
    info = tracezero.inspect_metadata(p)
    assert info["details"]["format"] == "PNG"
    assert info["details"]["width"] == 16
    assert info["details"]["height"] == 32

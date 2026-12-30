from pathlib import Path

import pytest

from nocturne.modules import ciphercore


def test_generate_password_length_and_charset():
    pwd = ciphercore.generate_password(24, use_symbols=True)
    assert len(pwd) == 24
    assert any(c.islower() for c in pwd)
    assert any(c.isupper() for c in pwd)
    assert any(c.isdigit() for c in pwd)
    assert any(not c.isalnum() for c in pwd)


def test_generate_password_rejects_short():
    with pytest.raises(ValueError):
        ciphercore.generate_password(4)


def test_sha256_and_verify(tmp_path: Path):
    f = tmp_path / "sample.txt"
    f.write_text("nocturne", encoding="utf-8")
    digest = ciphercore.sha256_file(f)
    assert len(digest) == 64
    ok = ciphercore.verify_file_integrity(f, digest)
    assert ok["match"] is True
    bad = ciphercore.verify_file_integrity(f, "0" * 64)
    assert bad["match"] is False


def test_encrypt_decrypt_roundtrip(tmp_path: Path):
    src = tmp_path / "secret.txt"
    original = b"top secret payload\n"
    src.write_bytes(original)
    enc = ciphercore.encrypt_file(src, "passphrase123")
    enc_path = Path(enc["output"])
    assert enc_path.exists()
    assert src.read_bytes() == original  # original untouched
    # decrypt to a new location
    out = tmp_path / "restored.txt"
    dec = ciphercore.decrypt_file(enc_path, "passphrase123", output=out)
    assert Path(dec["output"]).read_bytes() == original


def test_encrypt_does_not_overwrite_existing_output(tmp_path: Path):
    src = tmp_path / "data.bin"
    src.write_bytes(b"data")
    enc_path = tmp_path / "data.bin.enc"
    enc_path.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        ciphercore.encrypt_file(src, "pw")


def test_decrypt_wrong_passphrase(tmp_path: Path):
    src = tmp_path / "x.txt"
    src.write_text("hello", encoding="utf-8")
    enc = ciphercore.encrypt_file(src, "right-pass")
    with pytest.raises(ValueError):
        ciphercore.decrypt_file(enc["output"], "wrong-pass", output=tmp_path / "out.txt")

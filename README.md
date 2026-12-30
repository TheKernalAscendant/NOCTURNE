# NOCTURNE // VEIL V1

**Null Trust. Maximum Control.**

NOCTURNE is a local-first Linux security dashboard for the terminal, built by **THE KERNEL ASCENDANT**.  
It provides a polished Textual TUI for quick system inspection, network visibility, local crypto utilities, and exposure checks — without cloud dependencies or telemetry.

## Features

### [01] VEILSCAN
- Linux distribution and kernel detection
- Running process overview
- Listening port inspection
- Firewall status detection (firewalld / ufw / nftables)
- Available system update checks (dnf/apt, read-only)

### [02] PHANTOMNET
- Network interface inspection
- IP address overview (IPv4/IPv6)
- DNS configuration inspection (`/etc/resolv.conf`)
- VPN connection detection (interface + NetworkManager hints)
- Active connection overview

### [03] CIPHERCORE
- Secure password generation
- SHA-256 file hashing
- File integrity verification
- AES-256-GCM file encryption and decryption (passphrase-based, PBKDF2-HMAC-SHA256)

### [04] TRACEZERO
- Image and document metadata inspection (PNG/JPEG/PDF basics + filesystem metadata)
- Search selected directories for exposed API keys/secrets (redacted output)
- Sensitive file permission checks
- Redact discovered secrets in a file (explicit action only)

### [05] SYSTEM INFO
- Local system summary and security posture snapshot

## Security Principles

- **Local-first:** no cloud dependencies
- **No telemetry**
- **No unnecessary root privileges** (some inspections may show limited results without privileges)
- **No arbitrary shell command execution** (only fixed, safe system queries)
- **No secret exposure:** discovered secrets are redacted in output
- **No automatic system changes**
- **No original file overwrite during encryption/decryption** (outputs to new files)
- Graceful handling of missing tools, permissions, and malformed files

## Requirements

- Linux (tested with Fedora in mind)
- Python 3.12+
- Terminal with color support

Python dependencies (installed automatically):
- `textual`
- `rich`
- `psutil`
- `cryptography`

## Installation

### Option 1: Install from source (recommended)

```bash
git clone https://github.com/TheKernalAscendant/NOCTURNE.git
cd NOCTURNE
python3 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -e .
```

### Option 2: Run without installing (dev)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python -m nocturne
```

## Launch

```bash
nocturne
```

If you used the dev/run-without-install option:

```bash
PYTHONPATH=src python -m nocturne
```

## Usage

- Use the sidebar menu or keyboard shortcuts:
  - `1` VEILSCAN
  - `2` PHANTOMNET
  - `3` CIPHERCORE
  - `4` TRACEZERO
  - `5` SYSTEM INFO
  - `q` Quit
- For CIPHERCORE/TRACEZERO actions, select the module then type the action name in the prompt and press **Run** (or Enter).
- Encryption writes a new `.enc` file and never overwrites the original.
- Decryption writes a new output file and refuses to overwrite existing outputs.
- Secret redaction is explicit and only replaces matched secret patterns with `[REDACTED]`.

## Development

### Run tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

### Project layout

```text
.
├── src/nocturne/
│   ├── __main__.py        # CLI entry point
│   ├── modules/
│   │   ├── veilscan.py    # system inspection
│   │   ├── phantomnet.py # network inspection
│   │   ├── ciphercore.py # crypto utilities
│   │   └── tracezero.py  # metadata & exposure checks
│   └── ui/
│       └── app.py         # Textual dashboard
├── tests/
├── pyproject.toml
├── requirements.txt
└── LICENSE
```

## Notes

- Some network/process details may be limited by OS permissions. NOCTURNE reports this gracefully instead of failing.
- Update checks and firewall detection use safe, read-only system commands when available.
- Secret scanning is pattern-based (best-effort) and may produce false positives/negatives. Review findings before redacting.

## License

MIT License. See `LICENSE`.

---

**THE KERNEL ASCENDANT**  
`root@nocturne:~# sudo nocturne`

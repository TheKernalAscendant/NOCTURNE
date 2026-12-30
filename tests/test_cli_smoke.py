import subprocess
import sys
from pathlib import Path


def test_module_entrypoint_help_runs():
    # Launching the TUI is interactive; smoke-test module import and version instead.
    repo = Path(__file__).resolve().parents[1]
    code = "from nocturne import __version__; from nocturne.__main__ import main; print(__version__)"
    proc = subprocess.run([sys.executable, "-c", code], cwd=repo / "src", capture_output=True, text=True)
    assert proc.returncode == 0
    assert "1.0.0" in proc.stdout

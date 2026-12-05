import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_cli_status_runs_without_model():
    r = subprocess.run([sys.executable, "-m", "brain.cli", "status"], cwd=ROOT, input="", capture_output=True,
                       text=True, encoding="utf-8", timeout=60, env={**__import__("os").environ, "AGENT_TOOLS": "fake"})
    assert r.returncode == 0, r.stderr
    assert "Status:" in r.stdout and "[end_turn]" in r.stdout

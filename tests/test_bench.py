"""CI entry: runs the offline benchmark suites with the builtin scanner and enforces gates (B3-B6)."""
import subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True)


def test_offline_suites_and_gates():
    for s in ("planted", "canary", "injection"):
        r = run("bench/run_bench.py", s, "--scanner", "builtin")
        assert r.returncode == 0, r.stderr
    g = run("bench/check_gates.py")
    assert g.returncode == 0, g.stdout

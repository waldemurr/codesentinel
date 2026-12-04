"""Scan modes (Q-014, delta day 9/10): incremental content-hash state + history diff."""
import json, subprocess, sys, zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel import modes  # noqa: E402
from sentinel.cli import main  # noqa: E402

TOK = "ghp_" + "a" * 36                      # builtin scanner matches ghp_[A-Za-z0-9]{36}


def archive(tmp_path, name="customer.zip", bodies=None):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w") as zf:
        for fname, body in (bodies or {"src/a.py": f'TOKEN = "{TOK}"\n'}).items():
            zf.writestr(fname, body)
    return p


def scan(argv):
    return main(["scan", *argv])


def test_unmodified_archive_rescans_zero_files(tmp_path, capsys):
    src, out = archive(tmp_path), tmp_path / "out"
    assert scan([str(src), "--out", str(out), "--scanner", "builtin"]) == 0
    first = json.loads((out / "findings.json").read_text())
    assert len(first["findings"]) == 1
    # identical archive: scans 0 files -> empty report, exit 0, no raw rerun
    assert scan([str(src), "--out", str(out), "--scanner", "builtin", "--mode", "incremental"]) == 0
    assert "0 changed files" in capsys.readouterr().err
    assert json.loads((out / "findings.json").read_text())["findings"] == []
    state = json.loads((out / ".sentinel_state.json").read_text())
    assert state["archives"]["customer.zip"]["sha256"] and state["archives"]["customer.zip"]["files"]["src/a.py"]


def test_modified_archive_rescans_only_changed(tmp_path, capsys):
    src, out = archive(tmp_path), tmp_path / "out"
    assert scan([str(src), "--out", str(out), "--scanner", "builtin"]) == 0
    src.unlink()
    src = archive(tmp_path, bodies={"src/a.py": f'TOKEN = "{TOK}"\n',       # unchanged
                                    "src/new.py": f'KEY = "{TOK}"\n'})      # new file
    assert scan([str(src), "--out", str(out), "--scanner", "builtin", "--mode", "incremental"]) == 0
    err = capsys.readouterr().err
    assert "subset=1 file(s)" in err
    findings = json.loads((out / "findings.json").read_text())["findings"]
    assert {f["locations"][0]["file_path"] for f in findings} == {"src/new.py"}   # old file NOT rescanned


def test_directory_incremental_diffs_by_content(tmp_path, capsys):
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir()
    (repo / "a.py").write_text(f'TOKEN = "{TOK}"\n')
    assert scan([str(repo), "--out", str(out), "--scanner", "builtin", "--mode", "incremental"]) == 0
    (repo / "a.py").write_text(f'TOKEN = "{TOK}"\n')                        # same content, new mtime
    assert scan([str(repo), "--out", str(out), "--scanner", "builtin", "--mode", "incremental"]) == 0
    assert "0 changed files" in capsys.readouterr().err                     # content hash, not mtime
    (repo / "b.py").write_text("clean\n")
    assert scan([str(repo), "--out", str(out), "--scanner", "builtin", "--mode", "incremental"]) == 0
    assert "subset=1 file(s)" in capsys.readouterr().err


def test_history_mode_scans_diff_since_last_commit(tmp_path, capsys):
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir()
    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "t@t"); git("config", "user.name", "t")
    (repo / "a.py").write_text(f'TOKEN = "{TOK}"\n')
    git("add", "-A"); git("commit", "-qm", "one")
    # first history run: full tracked set
    assert scan([str(repo), "--out", str(out), "--scanner", "builtin", "--mode", "history"]) == 0
    head1 = modes.git_head(repo)
    state = json.loads((out / ".sentinel_state.json").read_text())
    assert state["repos"][str(repo.resolve())]["last_scan_commit"] == head1
    assert len(json.loads((out / "findings.json").read_text())["findings"]) == 1
    # commit a clean file: only it is in the subset; the token file is not rescanned
    (repo / "b.py").write_text("hello\n")
    git("add", "-A"); git("commit", "-qm", "two")
    assert scan([str(repo), "--out", str(out), "--scanner", "builtin", "--mode", "history"]) == 0
    assert "subset=1 file(s)" in capsys.readouterr().err
    assert json.loads((out / "findings.json").read_text())["findings"] == []
    # untracked file lands in the subset too
    (repo / "c.py").write_text("world\n")
    assert scan([str(repo), "--out", str(out), "--scanner", "builtin", "--mode", "history"]) == 0
    assert "subset=1 file(s)" in capsys.readouterr().err


def test_history_mode_on_archive_fails_loud(tmp_path):
    assert scan([str(archive(tmp_path)), "--out", str(tmp_path / "out"),
                 "--scanner", "builtin", "--mode", "history"]) == 2


def test_changed_files_ignores_deletions():
    prev = {"a.py": "h1", "gone.py": "h2"}
    tree = {"a.py": "h1", "b.py": "h3"}
    assert modes.changed_files(prev, tree) == {"b.py"}    # a deletion cannot leak: not scanned

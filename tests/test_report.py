"""Primary HTML report (Q-013) + dependency-coverage notice (Q-022)."""
import json, sys, zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel import report  # noqa: E402
from sentinel.content import detect_dependency_ecosystems  # noqa: E402
from sentinel.contracts import Finding, IntakeReport, Location  # noqa: E402
from sentinel.cli import main  # noqa: E402

RAW = "ghp_" + "a" * 36
TOK = "WORKING_s1_deadbeef"


def finding():
    return Finding(finding_id="abc123", fingerprint="f" * 32, source_tool="builtin", rule_id="github-token",
                   kind="content", data_class="secret", tier="T1b", confidence=0.85,
                   span_redacted=f'x = "{TOK}"', evidence="token in source",
                   features={"prefix_class": "github_pat", "entropy_bucket": "high"},
                   priority_reason=["t1b_default"],
                   locations=[Location(file_path="src/a.py", line_start=3, is_config=True)])


def intake():
    return IntakeReport(archive_name="cust.zip", archive_sha256="d" * 64, rejected=False, reject_reason=None,
                        files_total=2, files_scanned=2, files_skipped_oversize=0, symlinks_seen=0,
                        nested_archives=0, truncated=False, judge_calls=1, timings_s={"extract": 0.01})


def test_html_is_selfcontained_with_intake_and_per_finding_detail(tmp_path):
    out = tmp_path / "r"
    report.write_all([finding()], str(out), intake=intake(),
                     dep_coverage={"ecosystems": ["npm"], "cpp": False, "deps_requested": True})
    page = (out / "report.html").read_text()
    assert "http://" not in page and "https://" not in page.split("$schema")[0]  # no external resource refs in the page body
    assert "Intake report" in page and "cust.zip" in page and "extract" in page
    assert TOK in page                                   # masked vault token shown per finding
    assert RAW not in page                               # never the raw value
    assert "token · locations · safe features" in page
    assert "src/a.py:3" in page and "entropy_bucket" in page and "t1b_default" in page
    assert "config" in page                              # location marker chip
    assert (out / "findings.json").exists() and (out / "findings.sarif").exists() and (out / "intake.json").exists()


def test_dep_coverage_cpp_notice_and_not_requested(tmp_path):
    out = tmp_path / "r"
    report.write_all([finding()], str(out), intake=None,
                     dep_coverage={"ecosystems": [], "cpp": True, "deps_requested": False})
    page = (out / "report.html").read_text()
    assert "not available for C++/CMake ecosystems" in page
    assert "dependency scanning was not requested" in page
    report.write_all([], str(tmp_path / "r2"), intake=None,
                     dep_coverage={"ecosystems": ["cargo", "composer"], "cpp": False, "deps_requested": True})
    page2 = (tmp_path / "r2" / "report.html").read_text()
    assert "cargo, composer" in page2 and "covered by the OSV mirror" in page2


def test_dep_coverage_detection(tmp_path):
    (tmp_path / "Cargo.lock").write_text("")
    d = tmp_path / "src"; d.mkdir()
    (d / "main.cpp").write_text("int main(){}")
    (tmp_path / "composer.lock").write_text("")
    cov = detect_dependency_ecosystems(tmp_path)
    assert cov == {"ecosystems": ["cargo", "composer"], "cpp": True}


def test_cli_report_carries_intake_and_coverage(tmp_path):
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "a.py").write_text(f'TOKEN = "{RAW}"\n')
    (tmp_path / "repo" / "requirements.txt").write_text("requests==2.19.0\n")
    (tmp_path / "repo" / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.10)\n")
    out = tmp_path / "out"
    code = main(["scan", str(tmp_path / "repo"), "--out", str(out), "--scanner", "builtin"])
    assert code == 0
    page = (out / "report.html").read_text()
    assert "Intake report" in page and "extract" in page            # timings recorded at intake
    assert "pypi" in page and "not available for C++/CMake" in page
    assert RAW not in page and RAW not in (out / "findings.json").read_text()

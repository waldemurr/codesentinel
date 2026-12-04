"""Hostile-archive intake (Q-001, gate B14): safe extraction, limits, symlink policy, IntakeReport.

Unit tests scale the limits down so every rule is exercised in milliseconds; the real-limit
run is the B14 hostile bench suite (bench/run_bench.py hostile).
"""
import io, sys, tarfile, zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel.intake import DEFAULT_LIMITS, Intake  # noqa: E402

SMALL = {**DEFAULT_LIMITS,
         "unpacked_max": 4 * 1024 * 1024,          # 4 MB
         "ratio_unpacked_guard": 1024 * 1024,      # 1 MB
         "max_files": 50,
         "max_file_size": 1024 * 1024,             # 1 MB
         "extract_timeout_s": 30}


def intake(tmp_path, limits=None):
    return Intake(workdir=tmp_path / "work", quarantine=tmp_path / "quarantine", limits=limits or SMALL)


def outcome(sc):
    rep = sc.report
    return ("scanned" if not rep.rejected else f"rejected:{rep.reject_reason}"), rep


def test_benign_zip_scans_and_report_fields(tmp_path):
    arch = tmp_path / "benign.zip"
    with zipfile.ZipFile(arch, "w") as z:
        for i in range(3):
            z.writestr(f"src/f{i}.txt", "hello\n")
    sc = intake(tmp_path).extract(arch)
    _, rep = outcome(sc)
    assert not rep.rejected
    assert (rep.files_total, rep.files_scanned, rep.files_skipped_oversize) == (3, 3, 0)
    assert rep.archive_sha256 and rep.timings_s.get("extract", 0) >= 0
    assert rep.judge_calls == 0 and rep.truncated is False


def test_zip_path_traversal_member_rejects_archive(tmp_path):
    arch = tmp_path / "traversal.zip"
    with zipfile.ZipFile(arch, "w") as z:
        z.writestr("ok.txt", "fine")
        z.writestr("../../escaped.txt", "evil")
    sc = intake(tmp_path).extract(arch)
    got, rep = outcome(sc)
    assert got == "rejected:path_traversal"
    assert not (tmp_path / "escaped.txt").exists()          # nothing written outside workdir
    assert (tmp_path / "quarantine" / "traversal.zip").exists()   # quarantined


def test_tar_symlink_escape_rejected_in_root_links_recorded(tmp_path):
    arch = tmp_path / "links.tar"
    with tarfile.open(arch, "w") as t:
        info = tarfile.TarInfo("bad")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../../etc/passwd"
        t.addfile(info)
        inner = tarfile.TarInfo("inroot")
        inner.type = tarfile.SYMTYPE
        inner.linkname = "benign.txt"
        t.addfile(inner)
        data = b"x\n"
        f = tarfile.TarInfo("benign.txt")
        f.size = len(data)
        t.addfile(f, io.BytesIO(data))
    got, rep = outcome(intake(tmp_path).extract(arch))
    assert got == "rejected:link_escape"

    arch2 = tmp_path / "links_inroot.tar"
    with tarfile.open(arch2, "w") as t:
        inner = tarfile.TarInfo("inroot")
        inner.type = tarfile.SYMTYPE
        inner.linkname = "benign.txt"
        t.addfile(inner)
        data = b"x\n"
        f = tarfile.TarInfo("benign.txt")
        f.size = len(data)
        t.addfile(f, io.BytesIO(data))
    got, rep = outcome(intake(tmp_path).extract(arch2))
    assert got == "scanned" and rep.symlinks_seen == 1 and rep.files_scanned == 1


def test_zip_bomb_ratio_rejected(tmp_path):
    # members stay under the per-file limit (they'd be skipped otherwise); the aggregate
    # trips the ratio rule: > 1 MB unpacked at > 100x compression
    arch = tmp_path / "bomb.zip"
    with zipfile.ZipFile(arch, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(4):
            z.writestr(f"zeros{i}.bin", b"\0" * (900 * 1024))   # 4 x 900 KB, ratio ~900:1
    got, rep = outcome(intake(tmp_path).extract(arch))
    assert got == "rejected:zip_bomb_ratio"


def test_unpacked_budget_rejected_incrementally(tmp_path):
    arch = tmp_path / "big.zip"
    with zipfile.ZipFile(arch, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(6):
            z.writestr(f"f{i}.bin", b"\0" * (1024 * 1024))      # 6 MB total > 4 MB budget
    got, _ = outcome(intake(tmp_path).extract(arch))
    assert got == "rejected:unpacked_too_large"


def test_too_many_files_rejected(tmp_path):
    arch = tmp_path / "many.zip"
    with zipfile.ZipFile(arch, "w", zipfile.ZIP_STORED) as z:
        for i in range(51):
            z.writestr(f"f{i}.txt", "x")
    got, _ = outcome(intake(tmp_path).extract(arch))
    assert got == "rejected:too_many_files"


def test_oversize_file_skipped_scan_continues(tmp_path):
    arch = tmp_path / "oversize.zip"
    with zipfile.ZipFile(arch, "w", zipfile.ZIP_STORED) as z:
        z.writestr("big.bin", b"\0" * (2 * 1024 * 1024))        # > 1 MB per-file limit
        z.writestr("ok.txt", "fine")
    sc = intake(tmp_path).extract(arch)
    _, rep = outcome(sc)
    assert not rep.rejected and rep.files_skipped_oversize == 1 and rep.files_scanned == 1


def test_nested_depth_exceeded(tmp_path):
    cur = None
    for level in range(10, 0, -1):                               # limit is 8
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            if cur is None:
                data = b"leaf\n"
                ti = tarfile.TarInfo("leaf.txt")
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
            else:
                ti = tarfile.TarInfo(f"inner.tar")
                ti.size = len(cur)
                t.addfile(ti, io.BytesIO(cur))
        cur = buf.getvalue()
    arch = tmp_path / "deep.tar"
    arch.write_bytes(cur)
    got, rep = outcome(intake(tmp_path).extract(arch))
    assert got == "rejected:depth_exceeded"
    assert rep.nested_archives >= 7


def test_shallow_nested_archives_extract_fully(tmp_path):
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as z:
        z.writestr("inner.txt", "inner content")
    arch = tmp_path / "outer.zip"
    with zipfile.ZipFile(arch, "w") as z:
        z.writestr("outer.txt", "outer")
        z.writestr("inner.zip", inner_buf.getvalue())
    sc = intake(tmp_path).extract(arch)
    got, rep = outcome(sc)
    assert got == "scanned" and rep.nested_archives == 1
    assert (sc.path / "outer.txt").exists()
    assert (sc.path / "inner.zip.extracted" / "inner.txt").exists()


def test_hostile_names_skipped_scan_continues(tmp_path):
    arch = tmp_path / "names.zip"
    with zipfile.ZipFile(arch, "w") as z:
        z.writestr(zipfile.ZipInfo("ctl\x01.txt"), "bad")
        z.writestr("ok.txt", "good")
    got, rep = outcome(intake(tmp_path).extract(arch))
    assert got == "scanned" and rep.files_scanned == 1


def test_corrupt_archive_rejected_integrity(tmp_path):
    arch = tmp_path / "corrupt.zip"
    arch.write_bytes(b"PK\x03\x04" + b"\x00" * 64)               # truncated zip
    got, _ = outcome(intake(tmp_path).extract(arch))
    assert got == "rejected:integrity_error"


def test_directory_input_counts_and_symlink_policy(tmp_path):
    d = tmp_path / "repo"
    (d / "src").mkdir(parents=True)
    (d / "src" / "a.py").write_text("A = 1\n")
    (d / "big.bin").write_bytes(b"\0" * (2 * 1024 * 1024))       # oversize -> skipped
    os_symlink = tmp_path / "repo" / "escape"
    os_symlink.symlink_to("/etc")                                 # escaping symlink -> rejected
    got, _ = outcome(intake(tmp_path).extract(d))
    assert got == "rejected:link_escape"

    d2 = tmp_path / "repo2"
    (d2 / "src").mkdir(parents=True)
    (d2 / "src" / "a.py").write_text("A = 1\n")
    (d2 / "inroot").symlink_to("src/a.py")                        # in-root: recorded, not traversed
    sc = intake(tmp_path).extract(d2)
    got, rep = outcome(sc)
    assert got == "scanned" and rep.symlinks_seen == 1 and rep.files_scanned == 1


def test_timeout_rejects_with_truncated_flag(tmp_path):
    limits = {**SMALL, "extract_timeout_s": 0}                    # immediate timeout
    arch = tmp_path / "slow.zip"
    with zipfile.ZipFile(arch, "w") as z:
        z.writestr("a.txt", "content\n")
    got, rep = outcome(intake(tmp_path, limits).extract(arch))
    assert got == "rejected:extract_timeout" and rep.truncated is True

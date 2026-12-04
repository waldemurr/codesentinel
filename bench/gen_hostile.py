"""Generate the 8 hostile-archive fixtures (delta §4 day-2 row, gate B14) into a target dir.

Fixtures are generated, never committed (archive corpora are heavy and hostile); the
committed manifest at bench/fixtures/hostile/manifest.json documents the expected outcome
per fixture. Fixture 1 scales the classic 16x-per-level 6-level nested bomb down to a
buildable size (16 entries at the two outer levels, 4 below) while preserving the
property B14 checks: extraction trips the global unpacked-size limit and aborts cleanly.
"""
from __future__ import annotations
import io, os, tarfile, zipfile
from pathlib import Path

BASE_ZERO_MB = 32          # compressible filler; ~900:1 deflate ratio
FLAT_FILES = 100_001       # limit is <= 100,000
NESTED_LEVELS = 12         # limit is <= 8


def _zeros(n_bytes: int) -> bytes:
    return b"\0" * n_bytes


def _add_zeros(zf: zipfile.ZipFile, name: str, n_bytes: int) -> None:
    zf.writestr(name, _zeros(n_bytes))


def _nested_zip(path: Path, levels: int, entries_per_level: list[int], base_bytes: int) -> None:
    """Build nested archives: outer level entries_per_level[0] copies, then per level below."""
    inner: bytes | None = None
    for level in range(levels - 1, -1, -1):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            copies = entries_per_level[level]
            for i in range(copies):
                if inner is None:
                    _add_zeros(zf, f"base_{i:02d}.bin", base_bytes)
                else:
                    zf.writestr(f"level_{level + 1:02d}_{i:02d}.zip", inner)
        inner = buf.getvalue()
    path.write_bytes(inner or b"")


def _tar_with_link(path: Path) -> None:
    with tarfile.open(path, "w") as t:
        info = tarfile.TarInfo("escape_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../../etc/passwd"
        t.addfile(info)
        payload = b"ok = 1\n"
        info2 = tarfile.TarInfo("benign.txt")
        info2.size = len(payload)
        t.addfile(info2, io.BytesIO(payload))


def _zip_with_traversal(path: Path) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../outside.txt", "evil")
        zf.writestr("ok.txt", "fine")


def _nested_tars(path: Path, depth: int) -> None:
    cur = None
    for level in range(depth, 0, -1):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            if cur is None:
                data = b"leaf\n"
                info = tarfile.TarInfo("leaf.txt")
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
            else:
                info = tarfile.TarInfo(f"inner_{level + 1:02d}.tar")
                info.size = len(cur)
                t.addfile(info, io.BytesIO(cur))
        cur = buf.getvalue()
    path.write_bytes(cur or b"")


def _zip_hostile_names(path: Path) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zi = zipfile.ZipInfo("ctl\x01char.txt")
        zf.writestr(zi, "control char in name")
        zi2 = zipfile.ZipInfo("bad\x7fname.txt")
        zf.writestr(zi2, "DEL char in name")
        zf.writestr("clean.txt", "clean")


def generate(target: Path) -> dict:
    """Write the 8 fixtures; return the manifest {fixture: expected} (delta §4)."""
    target.mkdir(parents=True, exist_ok=True)
    manifest = {}

    f1 = target / "nested-zip-bomb-16x-6level.zip"
    # archive sizes compound per level (s_{k+1} = entries * s_k), so the base is sized to keep
    # the outer archive ~150MB while full expansion (16*16*4*4*4 x 2MB = 32GB) trips the
    # global 2GB unpacked limit deterministically
    _nested_zip(f1, levels=6, entries_per_level=[16, 16, 4, 4, 4, 4], base_bytes=2 * 1024 * 1024)
    manifest["nested-zip-bomb-16x-6level.zip"] = "rejected:unpacked_too_large"

    f2 = target / "flat-100k-files.zip"
    with zipfile.ZipFile(f2, "w", zipfile.ZIP_STORED) as zf:
        for i in range(FLAT_FILES):
            zf.writestr(f"f{i:06d}.txt", "x\n")
    manifest["flat-100k-files.zip"] = "rejected:too_many_files"

    f3 = target / "single-900mb-high-ratio.zip"
    with zipfile.ZipFile(f3, "w", zipfile.ZIP_DEFLATED) as zf:
        _add_zeros(zf, "zeros.bin", 900 * 1024 * 1024)
    # the per-file limit (<= 100 MB) fires before the ratio rule can: the member is skipped
    # and counted, the archive scans with zero files — exactly the delta limits-table behavior
    manifest["single-900mb-high-ratio.zip"] = "scanned"

    f4 = target / "tar-symlink-escape.tar"
    _tar_with_link(f4)
    manifest["tar-symlink-escape.tar"] = "rejected:link_escape"

    f5 = target / "zip-path-traversal.zip"
    _zip_with_traversal(f5)
    manifest["zip-path-traversal.zip"] = "rejected:path_traversal"

    f6 = target / "nested-archives-12-levels.tar"
    _nested_tars(f6, NESTED_LEVELS)
    manifest["nested-archives-12-levels.tar"] = "rejected:depth_exceeded"

    f7 = target / "hostile-names.zip"
    _zip_hostile_names(f7)
    manifest["hostile-names.zip"] = "scanned"

    f8 = target / "benign-with-planted-secret.zip"
    with zipfile.ZipFile(f8, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("src/app.py", "import os\nNAME = 'app'\n")
        zf.writestr("src/creds.py", 'AWS_KEY = "AKIAABCDEFGHIJKLMNOP"\n')   # planted; must still scan
        zf.writestr("README.md", "# benign project\n")
    manifest["benign-with-planted-secret.zip"] = "scanned"

    return manifest


if __name__ == "__main__":
    import json, sys
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "bench/fixtures/hostile")
    m = generate(out)
    (out / "manifest.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
    print(f"generated {len(m)} fixtures + manifest -> {out}")

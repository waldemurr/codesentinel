"""Content-file subset (delta day 8, Q-015): what the T2/PII pass reads at all.

Default excludes keep vendor trees and build artifacts out of the PII budget
(B11: T2 <= 20 min on the 10k-file archive; typically ~35% of files drop here):

    node_modules/  vendor/  target/  dist/  .venv/  __pycache__/  *.min.js

plus binary files (null-byte sniff on the first 8 KiB). Secret scanners keep their own
ignore rules — this subset governs content detectors (Presidio T2) and the incremental
state file, not the T1 pass.
"""
from __future__ import annotations
import fnmatch
from pathlib import Path, PurePosixPath

DEFAULT_EXCLUDES = ("node_modules/", "vendor/", "target/", "dist/", ".venv/", "__pycache__/", "*.min.js")
MAX_CONTENT_FILE = 2 * 1024 * 1024        # 2 MB: bigger files are not text-content candidates
_SNIFF = 8192


def is_excluded(rel: str, excludes: tuple[str, ...] | list[str] = DEFAULT_EXCLUDES) -> bool:
    """rel is a posix-style path relative to the scan root.
    Patterns: 'dir/'  -> any path component equals dir (the tree is excluded entirely);
              'a/b*' -> fnmatch against the whole relative path;
              'x*'   -> fnmatch against any single component (e.g. '*.min.js')."""
    parts = PurePosixPath(rel).parts
    for ex in excludes:
        if ex.endswith("/"):
            if ex[:-1] in parts:
                return True
        elif "/" in ex:
            if fnmatch.fnmatch(rel, ex):
                return True
        elif any(fnmatch.fnmatch(p, ex) for p in parts):
            return True
    return False


def is_binary(path: Path) -> bool:
    """Null byte in the first 8 KiB: treat as binary, never decode, never scan as content."""
    try:
        with open(path, "rb") as fh:
            return b"\x00" in fh.read(_SNIFF)
    except OSError:
        return True


def iter_content_files(root: str | Path, excludes: tuple[str, ...] | list[str] = DEFAULT_EXCLUDES,
                       max_size: int = MAX_CONTENT_FILE):
    """Yield (path, rel) for text files inside the content subset, sorted for determinism.
    Symlinks are never followed (intake policy: recorded, not traversed)."""
    base = Path(root)
    for p in sorted(base.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(base).as_posix()
        if is_excluded(rel, excludes) or p.stat().st_size > max_size or is_binary(p):
            continue
        yield p, rel


# -- dependency-coverage map (delta §3, Q-022) ----------------------------------------
# Ecosystems OSV-Scanner parses natively (five day-1 ecosystems + extras we detect to
# explain coverage); C++ is the known gap: CMake FetchContent has no lockfile, so C++
# repos get secrets+PII only and the report must say so explicitly.

DEP_MANIFESTS = {
    "npm": ("package-lock.json", "npm-shrinkwrap.json"),
    "pypi": ("requirements.txt", "requirements-dev.txt", "Pipfile.lock", "poetry.lock"),
    "go": ("go.mod", "go.sum"),
    "cargo": ("Cargo.lock",),
    "composer": ("composer.lock",),
    "maven": ("pom.xml",),
    "gradle": ("build.gradle", "build.gradle.kts"),
}
CPP_MARKERS = ("CMakeLists.txt", "Makefile.am", "meson.build",
               "*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hxx")


def detect_dependency_ecosystems(root: str | Path) -> dict:
    """Which ecosystems have manifests in the tree, and whether C/C++ sources are present
    (their dependency coverage is NOT available -> the report shows the delta §3 notice)."""
    names = [p.name for p in Path(root).rglob("*") if p.is_file() and not p.is_symlink()]
    ecosystems = sorted(eco for eco, mans in DEP_MANIFESTS.items()
                        if any(m in names for m in mans))
    cpp = any(fnmatch.fnmatch(n, pat) for n in names for pat in CPP_MARKERS)
    return {"ecosystems": ecosystems, "cpp": cpp}

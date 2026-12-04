"""Hostile-archive intake (delta §5/§6B, pilot day 2, gate B14).

Intake.extract is the only way an archive or directory enters the scan path: everything
downstream consumes only what Intake produced, inside the no-network container on tmpfs.
Intake owns limit enforcement, safe extraction, symlink policy, timeouts and the
IntakeReport. Rejections are not Findings — an archive that never scans produces only a
rejected IntakeReport (the archive is quarantined).

Hard limits (delta §6B; constructor overrides exist for tests — deployments pass the
signed config only):
    archive compressed size    <= 1 GB         -> reject archive_too_large
    unpacked size              <= 2 GB, enforced incrementally -> abort, quarantine,
                                                  report unpacked_too_large
    compression ratio          > 100x AND unpacked > 200 MB -> reject zip_bomb_ratio
    file count                 <= 100,000 (global, incl. nested) -> reject too_many_files
    nesting depth              <= 8            -> reject depth_exceeded
    per-file size              <= 100 MB       -> skip file, count, continue
    symlinks/hardlinks         escaping root   -> reject link_escape; in-root links are
                                                  recorded and never traversed
    path traversal members     archive rejected if any -> path_traversal
    non-UTF-8 / control names  skipped, scan continues
    extraction timeout         10 min          -> abort, quarantine, extract_timeout
    CRC/checksum failures      stop, quarantine -> integrity_error

Known limits: tar tail-truncation and zip trailing garbage surface as integrity_error;
nested-archive depth is measured per archive blob (an archive inside an archive), not per
directory level; a rejected archive is quarantined under <workdir>/quarantine/.
"""
from __future__ import annotations
import hashlib, os, re, shutil, tarfile, time, zipfile
from pathlib import Path
from .contracts import IntakeReport

GB, MB = 1024 * 1024 * 1024, 1024 * 1024

DEFAULT_LIMITS = {
    "archive_compressed_max": 1 * GB,
    "unpacked_max": 2 * GB,
    "ratio_max": 100,
    "ratio_unpacked_guard": 200 * MB,
    "max_files": 100_000,
    "max_depth": 8,
    "max_file_size": 100 * MB,
    "extract_timeout_s": 600,
}
NESTED_SUFFIXES = (".zip", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_TRAVERSAL = re.compile(r"(^|[/\\])\.\.([/\\]|$)|^[A-Za-z]:[\\/]|^/")


class Rejection(Exception):
    """Internal control flow; the caller sees a rejected IntakeReport, never an exception."""

    def __init__(self, rule: str):
        self.rule = rule
        super().__init__(rule)


class ScanDir:
    """What Intake hands downstream: a limits-checked extracted tree plus its report."""

    def __init__(self, path: Path, report: IntakeReport):
        self.path, self.report = path, report


def _file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_traversal(name: str) -> bool:
    return bool(_TRAVERSAL.search(name))


def _hostile_name(name: str) -> bool:
    return bool(_CTRL.search(name))


def _archive_file(p: Path) -> bool:
    joined = "".join(p.suffixes[-2:])
    return p.suffix in NESTED_SUFFIXES or joined in NESTED_SUFFIXES


class Intake:
    def __init__(self, workdir: Path | str, quarantine: Path | str | None = None,
                 limits: dict | None = None):
        self.workdir = Path(workdir)
        self.quarantine = Path(quarantine) if quarantine else self.workdir / "quarantine"
        self.limits = {**DEFAULT_LIMITS, **(limits or {})}   # signed-config override point
        self._unpacked_total = 0

    # -- public API ----------------------------------------------------------

    def extract(self, archive_path: Path | str) -> ScanDir:
        """Intake.extract(archive_path) -> ScanDir (rejected archives: report.rejected=True)."""
        src = Path(archive_path)
        start = time.time()
        rep = IntakeReport(archive_name=src.name, archive_sha256="", rejected=False,
                           reject_reason=None, files_total=0, files_scanned=0,
                           files_skipped_oversize=0, symlinks_seen=0, nested_archives=0,
                           truncated=False, judge_calls=0, timings_s={})
        dest = self._fresh_dest(src)
        try:
            rep.archive_sha256 = _file_sha256(src) if src.is_file() else "dir"
            self._unpacked_total = 0
            if src.is_file():
                self._extract_archive(src, dest, rep, depth=1, start=start)
            else:
                self._intake_directory(src, dest, rep)
            rep.files_scanned = self._count_tree(dest)
            rep.timings_s["extract"] = round(time.time() - start, 3)
            return ScanDir(dest, rep)
        except Rejection as r:
            rep.rejected, rep.reject_reason = True, r.rule
            rep.timings_s["extract"] = round(time.time() - start, 3)
            self._quarantine(src)
            return ScanDir(dest, rep)

    # -- directory input -----------------------------------------------------

    def _intake_directory(self, src: Path, dest: Path, rep: IntakeReport) -> None:
        """Directories skip extraction; files are copied into the workdir under the same
        limits, so the read-only input mount is never the scanned tree."""
        n = 0
        for p in sorted(src.rglob("*")):
            if p.is_symlink():
                rep.symlinks_seen += 1
                if self._link_escapes(src, p):
                    raise Rejection("link_escape")
                continue                                    # recorded, never traversed
            if not p.is_file():
                continue
            rel = p.relative_to(src).as_posix()
            if _hostile_name(rel):
                continue                                    # skipped, scan continues
            n += 1
            if n > self.limits["max_files"]:
                raise Rejection("too_many_files")
            if p.stat().st_size > self.limits["max_file_size"]:
                rep.files_skipped_oversize += 1
                continue
            out = dest / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, out)

    # -- archives --------------------------------------------------------------

    def _extract_archive(self, src: Path, dest: Path, rep: IntakeReport, depth: int, start: float) -> None:
        """depth = this archive's nesting level (outer archive = 1). Contents live at the
        same level; an archive found among them is extracted at depth + 1."""
        if depth > self.limits["max_depth"]:
            raise Rejection("depth_exceeded")
        if depth > 1:
            rep.nested_archives += 1
        if src.is_file() and src.stat().st_size > self.limits["archive_compressed_max"]:
            raise Rejection("archive_too_large")
        if zipfile.is_zipfile(src):
            with zipfile.ZipFile(src) as z:
                members = self._zip_member_list(z, rep)
                self._extract_members(z, members, dest, rep, start)
        else:
            try:
                with tarfile.open(src) as t:
                    members = self._tar_member_list(t, rep)
                    self._extract_members(t, members, dest, rep, start)
            except (tarfile.TarError, EOFError, OSError) as e:
                raise Rejection("integrity_error") from e
        for blob in sorted(dest.rglob("*")):
            if blob.is_file() and _archive_file(blob):
                inner_dest = blob.parent / (blob.name + ".extracted")
                self._extract_archive(blob, inner_dest, rep, depth=depth + 1, start=start)
                blob.unlink()                               # scan the extracted tree, not the blob

    def _zip_member_list(self, z: zipfile.ZipFile, rep: IntakeReport) -> list[zipfile.ZipInfo]:
        infos = [i for i in z.infolist() if not i.is_dir()]
        if len(infos) > self.limits["max_files"]:
            raise Rejection("too_many_files")
        if sum(i.compress_size for i in infos) > self.limits["archive_compressed_max"]:
            raise Rejection("archive_too_large")
        members = []
        for info in infos:
            name = info.filename.replace("\\", "/")
            if _is_traversal(name):
                raise Rejection("path_traversal")            # rejected if > 0 (default policy)
            if _hostile_name(name):
                continue                                     # listed/skipped, scan continues
            if info.file_size > self.limits["max_file_size"]:
                rep.files_skipped_oversize += 1
                continue
            members.append(info)
        if sum(i.file_size for i in members) > self.limits["unpacked_max"]:
            raise Rejection("unpacked_too_large")
        return members

    def _tar_member_list(self, t: tarfile.TarFile, rep: IntakeReport) -> list[tarfile.TarInfo]:
        try:
            all_members = t.getmembers()
        except tarfile.TarError as e:
            raise Rejection("integrity_error") from e
        if len(all_members) > self.limits["max_files"]:
            raise Rejection("too_many_files")
        members = []
        for m in all_members:
            name = m.name
            if _is_traversal(name):
                raise Rejection("path_traversal")
            if m.issym() or m.islnk():
                rep.symlinks_seen += 1
                if self._tar_link_escapes(m):
                    raise Rejection("link_escape")
                continue                                     # recorded, not traversed
            if not m.isfile():
                continue                                     # devices/fifos never materialize
            if _hostile_name(name):
                continue
            if m.size > self.limits["max_file_size"]:
                rep.files_skipped_oversize += 1
                continue
            members.append(m)
        if sum(m.size for m in members) > self.limits["unpacked_max"]:
            raise Rejection("unpacked_too_large")
        return members

    def _extract_members(self, a, members, dest: Path, rep: IntakeReport, start: float) -> None:
        unpacked = compressed = 0
        for m in members:
            if time.time() - start > self.limits["extract_timeout_s"]:
                rep.truncated = True
                raise Rejection("extract_timeout")
            if isinstance(a, zipfile.ZipFile):
                rel, size, csize = Path(m.filename.replace("\\", "/")), m.file_size, m.compress_size
            else:
                rel, size, csize = Path(m.name), m.size, m.size   # tar headers carry no ratio info
            unpacked += size
            compressed += csize
            self._unpacked_total += size                     # global across nested levels
            if unpacked > self.limits["unpacked_max"] or self._unpacked_total > self.limits["unpacked_max"]:
                raise Rejection("unpacked_too_large")
            if unpacked > self.limits["ratio_unpacked_guard"] and \
                    unpacked / max(compressed, 1) > self.limits["ratio_max"]:
                raise Rejection("zip_bomb_ratio")
            if rep.files_total + 1 > self.limits["max_files"]:
                raise Rejection("too_many_files")            # global count, partial counts kept
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                if isinstance(a, zipfile.ZipFile):
                    with a.open(m) as fsrc, open(target, "wb") as fdst:
                        shutil.copyfileobj(fsrc, fdst)
                else:
                    a.extract(m, dest, set_attrs=False)
            except (zipfile.BadZipFile, tarfile.TarError, OSError) as e:
                raise Rejection("integrity_error") from e
            rep.files_total += 1

    # -- helpers -------------------------------------------------------------

    def _fresh_dest(self, src: Path) -> Path:
        self.workdir.mkdir(parents=True, exist_ok=True)
        dest = self.workdir / (src.stem.replace(" ", "_") or "input")
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        return dest

    def _quarantine(self, src: Path) -> None:
        if not src.is_file():
            return
        self.quarantine.mkdir(parents=True, exist_ok=True)
        try:
            shutil.move(str(src), str(self.quarantine / src.name))
        except shutil.Error:
            pass                                             # already quarantined (nested call)

    def _link_escapes(self, root: Path, link: Path) -> bool:
        try:
            target = (link.parent / os.readlink(link)).resolve()
            return not str(target).startswith(str(root.resolve()))
        except OSError:
            return True

    def _tar_link_escapes(self, m: tarfile.TarInfo) -> bool:
        t = m.linkname
        if t.startswith("/") or (len(t) > 1 and t[1] == ":"):
            return True
        depth = 0
        for part in os.path.normpath(os.path.join(os.path.dirname(m.name), t)).split(os.sep):
            depth += -1 if part == ".." else (1 if part not in (".", "") else 0)
            if depth < 0:
                return True
        return False

    def _count_tree(self, dest: Path) -> int:
        return sum(1 for p in dest.rglob("*") if p.is_file() and not p.is_symlink())

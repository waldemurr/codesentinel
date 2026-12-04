"""Scan modes (delta §6B day 9/10, Q-014): --mode full|incremental|history.

full        scan everything (default; no state is read or written).
incremental content-hash state: an archive is keyed by its NAME in the state file and its
            sha256 stored alongside the per-file hash map. A rescan of an unmodified archive
            scans 0 files; a modified one scans only new/changed files (removed files are
            ignored — a deletion cannot leak). Directories are keyed by resolved path.
history     git inputs only: files changed since `last_scan_commit` (diff HEAD~.. plus
            untracked files); the pointer advances only after a completed scan.

State lives in a JSON file — default `<out>/.sentinel_state.json`. NOT in the intake work
dir: the work dir is wiped after every scan (container tmpfs, per-archive teardown), so the
report output dir is the only location that survives between cron runs. The state holds
hashes and paths only — never candidate values.
"""
from __future__ import annotations
import hashlib, json, subprocess
from pathlib import Path

STATE_NAME = ".sentinel_state.json"


def state_path(out: str, override: str | None = None) -> Path:
    return Path(override) if override else Path(out) / STATE_NAME


def load_state(path: Path) -> dict:
    if not path.exists():
        return {"archives": {}, "repos": {}}
    try:
        state = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return {"archives": {}, "repos": {}}   # corrupt state == never silently rescan-deny: start fresh
    state.setdefault("archives", {})
    state.setdefault("repos", {})
    return state


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
    tmp.replace(path)                          # atomic enough for cron; no torn state file


def file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_hashes(root: str | Path) -> dict[str, str]:
    """rel path -> sha256 for every file under root (symlinks skipped, intake policy)."""
    base = Path(root)
    return {p.relative_to(base).as_posix(): file_sha256(p)
            for p in sorted(base.rglob("*")) if p.is_file() and not p.is_symlink()}


def changed_files(prev_files: dict[str, str], tree: dict[str, str]) -> set[str]:
    """New or content-modified rel paths. Deletions are deliberately NOT in the subset."""
    return {rel for rel, h in tree.items() if prev_files.get(rel) != h}


def incremental_archive(state: dict, archive_name: str, archive_sha: str,
                        tree: dict[str, str]) -> set[str]:
    """Subset for an archive rescan. Identical archive -> empty set (scans 0 files)."""
    prev = state["archives"].get(archive_name)
    if prev and prev.get("sha256") == archive_sha:
        return set()
    return changed_files((prev or {}).get("files", {}), tree)


def incremental_dir(state: dict, repo_key: str, tree: dict[str, str]) -> set[str]:
    return changed_files(state["repos"].get(repo_key, {}).get("files", {}), tree)


def record_archive(state: dict, archive_name: str, archive_sha: str, tree: dict[str, str]) -> None:
    state["archives"][archive_name] = {"sha256": archive_sha, "files": tree}


def record_dir(state: dict, repo_key: str, tree: dict[str, str], head: str | None = None) -> None:
    entry = {"files": tree}
    if head:
        entry["last_scan_commit"] = head
    state["repos"][repo_key] = entry


def git_head(repo: str | Path) -> str | None:
    r = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def history_files(repo: str | Path, last_commit: str | None) -> tuple[set[str], str | None]:
    """(files changed since last_commit, current HEAD). First run: every tracked file plus
    untracked ones (a full scan, computed the git way). Failure to run git -> loud error."""
    def git(*args: str) -> str:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"history mode needs a git checkout: git {' '.join(args[:2])} failed: "
                               f"{r.stderr.strip()[:200]}")
        return r.stdout
    head = git("rev-parse", "HEAD").strip()
    files: set[str] = set()
    if last_commit:
        files |= {line[3:] for line in git("diff", "--name-status", f"{last_commit}..HEAD").splitlines()
                  if line[:1] in "AMR" and len(line) > 3}          # renames: scan the new name
    else:                                                          # first run: every tracked file
        files |= {line for line in git("ls-files").splitlines() if line}
    files |= {line for line in git("ls-files", "--others", "--exclude-standard").splitlines() if line}
    return files, head

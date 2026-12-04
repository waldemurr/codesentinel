"""Download pinned scanner binaries and verify SHA-256 against tools.lock.yaml.
First run with --record writes hashes (trust-on-first-use): verify them against the vendor's published
checksums or attestations (e.g. `gh attestation verify`, or the release's checksums.txt) BEFORE committing
tools.lock.yaml. Reason: a scanner you run on every repo is a supply-chain target (Trivy 0.69.4-0.69.6
were malicious in March 2026).

Verification scope (B12-widened, delta day 1):
  binaries  — sha256 of bin/<name> (archive: fields unwrap the vendor tarball, hash the binary)
  images    — registry manifest digest, checked WITHOUT pulling layers via
              `docker buildx imagetools inspect repo:tag` (skipped with a note when docker is absent)
  models    — sha256 of the file at the model's `path` entry (when the model is on this box)
--record writes values back into tools.lock.yaml with a surgical text edit that preserves comments
(a yaml.safe_dump rewrite would destroy the pinning-protocol header).
"""
from __future__ import annotations
import argparse, hashlib, re, shutil, stat, subprocess, sys, tarfile, tempfile, urllib.request
from pathlib import Path
import yaml

LOCK = Path(__file__).resolve().parents[1] / "tools.lock.yaml"
BIN = Path(__file__).resolve().parents[1] / "bin"
UNSET = re.compile(r"^(PIN_ME|PENDING|$)")          # not yet pinned => B12 cannot pass
DIGEST_RX = re.compile(r"^sha256:[0-9a-f]{64}$")
REQUEST_TIMEOUT_S = 300


def check_images_models(lock: dict, bad: list[str]) -> None:
    """Structural check for the B12-widened scope: image digests and model hash must be
    pinned; anything still PENDING is reported as a problem, not silently skipped."""
    for name, img in (lock.get("images") or {}).items():
        digest = str(img.get("digest", ""))
        if not DIGEST_RX.match(digest):
            bad.append(f"image {name}: digest missing or malformed ({digest or 'empty'})")
        if UNSET.match(str(img.get("tag", ""))):
            bad.append(f"image {name}: tag unpinned")
    for name, model in (lock.get("models") or {}).items():
        if UNSET.match(str(model.get("sha256", ""))):
            bad.append(f"model {name}: sha256 unpinned (B12 covers the model GGUF)")
        if UNSET.match(str(model.get("license", ""))):
            bad.append(f"model {name}: license not verified (delta §2 pinning requirement)")


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "codesentinel-fetch-tools"})
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_S) as r, open(dest, "wb") as out:
        shutil.copyfileobj(r, out)


def fetch_tool(name: str, t: dict, dest: Path) -> None:
    """Download the pinned release asset into bin/<name>; unwrap vendor tarballs so the
    hashed artifact is the binary we actually run, never the container archive.
    When the lock carries asset_sha256 (the vendor's checksums.txt value), the download is
    verified against it BEFORE anything is extracted — a tampered asset never reaches bin/."""
    tmp = Path(tempfile.mkdtemp(prefix=f"fetch-{name}-"))
    try:
        blob = tmp / "asset"
        print(f"fetching {name} {t['version']}")
        _download(t["url"], blob)
        if t.get("asset_sha256"):
            got = sha256(blob)
            if got != t["asset_sha256"]:
                raise RuntimeError(f"{name}: downloaded asset sha256 {got} does not match the "
                                   f"vendor-pinned asset_sha256 {t['asset_sha256']} — refusing to install")
        if t.get("archive") == "tar.gz":
            with tarfile.open(blob) as tar:
                members = [m for m in tar.getmembers() if m.isfile() and Path(m.name).name == t.get("member", name)]
                if len(members) != 1:
                    raise RuntimeError(f"{name}: expected exactly one member "
                                       f"'{t.get('member', name)}' in the tarball, got {len(members)}")
                with tar.extractfile(members[0]) as src, open(dest, "wb") as out:
                    shutil.copyfileobj(src, out)
        else:
            shutil.move(str(blob), str(dest))
        dest.chmod(dest.stat().st_mode | stat.S_IEXEC)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def registry_digest(repo_tag: str) -> str | None:
    """Manifest digest from the live registry (no layer pull). None when docker is unavailable."""
    buildx = shutil.which("docker")
    if not buildx:
        return None
    r = subprocess.run(["docker", "buildx", "imagetools", "inspect", repo_tag],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None
    m = re.search(r"^Digest:\s+(sha256:[0-9a-f]{64})\s*$", r.stdout, re.M)
    return m.group(1) if m else None


def _edit_lock_value(text: str, section: str, name: str, field: str, value: str) -> str:
    """Replace `<field>: "..."` inside `tools|images|models.<name>` while preserving every
    comment and key order (same principle as scripts/ledger_edit.py)."""
    in_section = in_block = False
    out = []
    rx = re.compile(rf'^(\s*{field}:\s*")([^"]*)("\s*(?:#.*)?)$')
    for line in text.splitlines(keepends=True):
        m = re.match(r"^(tools|images|models):\s*(?:#.*)?$", line)
        if m:
            in_section = m.group(1) == section
        elif re.match(r"^  \S", line):
            in_block = in_section and line.split(":")[0].strip() == name
        elif line.strip() and not line.startswith(" "):
            in_section = in_block = False   # a top-level key or col-0 comment ends the section
        # blank and deeper-indented lines never reset state
        if in_block:
            m = rx.match(line)
            if m:
                line = f'{m.group(1)}{value}{m.group(3)}\n' if line.endswith("\n") \
                    else f'{m.group(1)}{value}{m.group(3)}'
        out.append(line)
    return "".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--record", action="store_true", help="TOFU: fetch and write hashes back into tools.lock.yaml")
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    lock_text = LOCK.read_text()
    lock = yaml.safe_load(lock_text)
    BIN.mkdir(exist_ok=True)
    bad = 0
    for name, t in (lock.get("tools") or {}).items():
        dest = BIN / name
        pinned = bool(t.get("sha256")) and not UNSET.match(str(t.get("sha256")))
        if not pinned:
            print(f"UNPINNED tool {name}: sha256 still a placeholder — B12 cannot pass (run --record after filling the url)")
            bad += 1
        if not dest.exists() and not a.verify_only and not UNSET.match(str(t.get("version", ""))):
            fetch_tool(name, t, dest)
        if not dest.exists():
            if pinned:
                print(f"MISSING {name} (hash pinned; run without --verify-only to fetch)")
                bad += 1
            continue                        # placeholder tool: already reported UNPINNED
        got = sha256(dest)
        if a.record and not pinned:
            lock_text = _edit_lock_value(lock_text, "tools", name, "sha256", got)
            print(f"recorded {name} sha256 {got}")
        elif pinned and t.get("sha256") != got:
            print(f"HASH MISMATCH {name}: {got}")
            bad += 1
    for name, img in (lock.get("images") or {}).items():
        ref = f'{img["repository"]}:{img["tag"]}'
        got = registry_digest(ref)
        if got is None:
            print(f"NOTE image {name}: docker/buildx unavailable — digest not re-verified against the registry")
        elif a.record and not DIGEST_RX.match(str(img.get("digest", ""))):
            lock_text = _edit_lock_value(lock_text, "images", name, "digest", got)
            print(f"recorded image {name} digest {got}")
        elif img.get("digest") != got:
            print(f"DIGEST MISMATCH image {name}: registry {got} != lock {img.get('digest')}")
            bad += 1
    for name, model in (lock.get("models") or {}).items():
        path = Path(model.get("path", f"models/{name}.gguf"))
        if not path.exists():
            print(f"NOTE model {name}: file {path} not on this box — hash unverifiable here")
            continue
        got = sha256(path)
        if a.record and UNSET.match(str(model.get("sha256", ""))):
            lock_text = _edit_lock_value(lock_text, "models", name, "sha256", got)
            print(f"recorded model {name} sha256 {got}")
        elif not UNSET.match(str(model.get("sha256", ""))) and model.get("sha256") != got:
            print(f"HASH MISMATCH model {name}: {got}")
            bad += 1
    problems: list[str] = []
    check_images_models(lock, problems)
    for p in problems:
        print(f"UNPINNED {p}")
    bad += len(problems)
    if a.record and lock_text != LOCK.read_text():
        LOCK.write_text(lock_text)
        print("recorded; now verify against vendor checksums/attestations BEFORE committing")
    print("tools ok" if not bad else f"{bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

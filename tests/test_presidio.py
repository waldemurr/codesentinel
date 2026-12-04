"""Content-file subset + Presidio T2 adapter (Q-015, delta day 8)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel.adapters import presidio  # noqa: E402
from sentinel.content import DEFAULT_EXCLUDES, is_binary, is_excluded, iter_content_files  # noqa: E402


def test_excludes_cover_delta_defaults():
    yes = ["node_modules/pkg/index.js", "vendor/lib/x.py", "target/debug/out", "dist/bundle.js",
           ".venv/lib/site.py", "__pycache__/a.cpython-313.pyc", "app/static/jquery.min.js",
           "node_modules", "vendor/x/y", "dist"]
    no = ["src/app.js", "docs/vendor-notes.md", "vendored.py", "distribution/list.txt", "lib/min_js.py"]
    for rel in yes:
        assert is_excluded(rel, DEFAULT_EXCLUDES), rel
    for rel in no:
        assert not is_excluded(rel, DEFAULT_EXCLUDES), rel


def test_binary_sniff_and_content_iter(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("var secret=1;\n")
    (tmp_path / "app.py").write_text("name = 'Jane Doe'\n")
    (tmp_path / "blob.bin").write_bytes(b"PNG\x00\x00" + b"a" * 100)
    (tmp_path / "big.log").write_text("x" * 3 * 1024 * 1024)
    rels = [rel for _, rel in iter_content_files(tmp_path)]
    assert rels == ["app.py"]                 # vendor, binary and oversize all dropped
    assert is_binary(tmp_path / "blob.bin") and not is_binary(tmp_path / "app.py")


class _Hit:
    def __init__(self, entity_type, start, end, score=0.85):
        self.entity_type, self.start, self.end, self.score = entity_type, start, end, score


def test_candidates_map_offsets_lines_and_tier():
    text = "hello\nemail: jane@example.org\nbye"
    start = text.index("jane@example.org")
    hits = [_Hit("EMAIL_ADDRESS", start, start + len("jane@example.org"), 0.9)]
    [c] = presidio.to_candidates(text, hits, "a.txt")
    assert (c.path, c.line, c.tier, c.data_class) == ("a.txt", 2, "T2", "pii")
    assert c.raw == "jane@example.org" and c.source_tool == "presidio"
    assert presidio.to_candidates(text, [], "a.txt") == []
    assert presidio.to_candidates(text, [_Hit("PERSON", 0, 0)], "a.txt") == []  # whitespace-only dropped
    assert len(presidio.to_candidates(text, [_Hit("PERSON", 0, 4)], "a.txt")) == 1


def test_scan_uses_subset_and_stub_analyzer(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "n.js").write_text("Jane\n")
    (tmp_path / "a.py").write_text("Jane\nBob\n")
    seen = []

    def analyzer(text, language):
        seen.append(text)
        bob = text.index("Bob") if "Bob" in text else -1
        return [_Hit("PERSON", 0, 4, 0.8)] + ([_Hit("PERSON", bob, bob + 3, 0.8)] if bob >= 0 else [])

    cands = presidio.scan(str(tmp_path), analyzer=analyzer)
    assert seen == ["Jane\nBob\n"]            # vendored file never analyzed
    assert len(cands) == 2 and all(c.tier == "T2" and c.rule_id == "PERSON" for c in cands)
    assert [c.line for c in cands] == [1, 2]


def test_missing_extra_fails_loud_with_install_hint():
    try:
        import presidio_analyzer  # noqa: F401
        pytest.skip("presidio installed on this box")
    except ImportError:
        pass
    with pytest.raises(RuntimeError, match=r"codesentinel\[pii\]"):
        presidio.scan("no-such-root")         # engine() raises before any file walk

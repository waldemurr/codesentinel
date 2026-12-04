"""B12-widened pinning: tools.lock structure, image digest, model entry, judge grammar (Q-008, Q-011)."""
import re, sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LOCK = yaml.safe_load((ROOT / "tools.lock.yaml").read_text())
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
DIGEST_RX = re.compile(r"^sha256:[0-9a-f]{64}$")


def test_trufflehog_is_bench_only():
    th = LOCK["tools"]["trufflehog"]
    assert th.get("bench_only") is True   # delta §2: absent from the customer scan path entirely


def test_all_binary_entries_carry_pin_fields():
    for name, t in LOCK["tools"].items():
        assert {"version", "url", "sha256"} <= set(t), name


def test_llama_image_pinned_by_digest():
    img = LOCK["images"]["llama-cpp-server"]
    assert img["variant"] == "cuda"                      # 5090 default; ROCm pinned at deployment
    assert DIGEST_RX.match(img["digest"])
    # digest fetched from ghcr.io for tag server-cuda (see tools.lock header for the date)
    assert img["repository"] == "ghcr.io/ggml-org/llama.cpp" and img["tag"] == "server-cuda"


def test_compose_judge_uses_the_locked_digest_and_grammar():
    judge = COMPOSE["services"]["judge"]
    img = LOCK["images"]["llama-cpp-server"]
    ref = f'{img["repository"]}:{img["tag"]}@{img["digest"]}'
    assert judge["image"] == ref                          # compose must never float off the lock
    assert any("/grammars/verdict.gbnf" in part for part in judge["command"])
    assert any(v.endswith("/grammars:ro") for v in judge["volumes"])


def test_model_gguf_is_a_first_class_lock_entry():
    m = LOCK["models"]["judge-gguf"]
    assert "sha256" in m and "license" in m and m["quant"] == "Q8_0"   # B12 covers the model
    # values are explicitly PENDING until day-6 pinning on the update box (documented, not fake)
    assert m["sha256"].startswith("PENDING") and m["license"].startswith("PENDING")


def test_verdict_grammar_constrains_every_schema_field():
    g = (ROOT / "grammars" / "verdict.gbnf").read_text()
    assert "root ::=" in g
    for lit in ("leak", "safe", "uncertain",                          # verdict
                "secret", "pii", "proprietary", "trade_secret",       # data_class
                "block", "redact", "warn", "ignore"):                 # suggested_action
        assert f'\\"{lit}\\"' in g, f"grammar missing enum value {lit}"   # GBNF escapes quotes
    assert '\\"reason\\"' in g

def test_tools_with_real_urls_are_hash_pinned():
    """Q-008: a tool whose vendor release is known must carry a real 64-hex sha256.
    betterleaks keeps its ORG/REPO placeholder (and stays UNPINNED in --verify-only)."""
    for name, t in LOCK["tools"].items():
        if "ORG/REPO" not in t.get("url", ""):
            assert re.fullmatch(r"[0-9a-f]{64}", str(t.get("sha256", ""))), \
                f"{name}: vendor release known but sha256 unpinned"
            assert re.fullmatch(r"[0-9a-f]{64}", str(t.get("asset_sha256", ""))), \
                f"{name}: missing vendor asset_sha256 (checksums.txt cross-check)"


def test_fetch_tools_lock_edit_preserves_comments_and_scopes_to_block():
    """The --record write-back must not destroy the pinning-protocol header comments and
    must replace the sha256 of exactly the named tool (blank lines between blocks included)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("fetch_tools", ROOT / "scripts" / "fetch_tools.py")
    ft = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ft)
    sample = ('# header comment\n'
              'tools:\n'
              '  a:\n'
              '    sha256: "PIN_ME"\n'
              '\n'                      # blank line between blocks must not reset the parser
              '  b:\n'
              '    # inner comment\n'
              '    sha256: "PIN_ME"\n'
              'images:\n'
              '  img:\n'
              '    digest: "sha256:%s"\n' % ("0" * 64))
    out = ft._edit_lock_value(sample, "tools", "b", "sha256", "f" * 64)
    assert "# header comment" in out and "# inner comment" in out
    assert 'sha256: "PIN_ME"' in out                     # tool a untouched
    assert f'sha256: "{"f" * 64}"' in out                # tool b replaced
    assert f'digest: "sha256:{"0" * 64}"' in out         # images untouched
    import yaml as _y
    assert _y.safe_load(out)["tools"]["b"]["sha256"] == "f" * 64

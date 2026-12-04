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

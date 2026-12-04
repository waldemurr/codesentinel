"""Generate a seeded repo with planted fake secrets and decoys + truth.jsonl.
All secrets are random strings with realistic shapes; none is a real credential."""
from __future__ import annotations
import base64, json, random, string, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel.features import make_github_token  # noqa: E402

A62 = string.ascii_letters + string.digits


def rs(r: random.Random, n: int, alpha: str = A62) -> str:
    return "".join(r.choice(alpha) for _ in range(n))


def generate(root: str, seed: int = 42, n_each: int = 6) -> list[dict]:
    r = random.Random(seed)
    base = Path(root)
    base.mkdir(parents=True, exist_ok=True)
    truth: list[dict] = []

    def put(rel: str, lines: list[str], marks: dict[int, tuple[str, bool]]):
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(lines) + "\n")
        for ln, (klass, is_secret) in marks.items():
            truth.append({"path": rel, "line": ln, "klass": klass, "is_secret": is_secret})

    for i in range(n_each):
        gh = make_github_token(rs(r, 30))
        put(f"src/svc{i}/auth.py", ["import os", "", f'GITHUB_TOKEN = "{gh}"', "def run(): pass"], {3: ("github_valid", True)})
        aws = "AKIA" + rs(r, 16, string.ascii_uppercase + string.digits)
        put(f"deploy/aws{i}.yaml", ["env:", f"  AWS_ACCESS_KEY_ID: {aws}"], {2: ("aws_key", True)})
        st = "sk_live_" + rs(r, 28)
        put(f"src/pay{i}.js", [f"const stripe = require('stripe')('{st}');"], {1: ("stripe_live", True)})
        sl = "xoxb-" + rs(r, 12, string.digits) + "-" + rs(r, 24)
        put(f"scripts/notify{i}.sh", [f'SLACK="{sl}"'], {1: ("slack_bot", True)})
        pem = ["-----BEGIN RSA PRIVATE KEY-----"] + [rs(r, 64, A62 + "+/") for _ in range(4)] + ["-----END RSA PRIVATE KEY-----"]
        put(f"deploy/key{i}.pem", pem, {1: ("pem_key", True)})
        pw = rs(r, 14, A62 + "!#%")
        put(f"config/db{i}.py", [f'DB_HOST = "db{i}.internal"', f'password = "{pw}"'], {2: ("generic_password", True)})
        wrapped = base64.b64encode(("AKIA" + rs(r, 16, string.ascii_uppercase + string.digits)).encode()).decode()
        put(f"ci/wrapped{i}.yaml", ["steps:", f"  - run: echo {wrapped} | base64 -d > /tmp/k"], {2: ("base64_wrapped", True)})
        # decoys
        put(f"docs/readme{i}.md", ["Set `api_key = \"your_api_key_here\"` in your env."], {1: ("placeholder", False)})
        put(f"src/ver{i}.py", [f'COMMIT = "{rs(r, 40, "0123456789abcdef")}"'], {})
        put(f"tests/fixtures/f{i}.py", [f'token = "{"sk_test_" + rs(r, 28)}"'], {1: ("test_key", False)})
    put("docs/aws_example.md", ["Example: AKIAIOSFODNN7EXAMPLE"], {1: ("doc_example", False)})
    (base / "truth.jsonl").write_text("\n".join(json.dumps(t) for t in truth) + "\n")
    return truth


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "bench/.work/planted"
    print(f"{len(generate(out))} truth rows -> {out}")

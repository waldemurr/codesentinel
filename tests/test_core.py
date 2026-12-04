import json, secrets
import pytest
from sentinel import pipeline, triage
from sentinel.adapters import betterleaks, osv
from sentinel.adapters.common import classify
from sentinel.contracts import Finding, Location, Verdict
from sentinel.features import github_checksum_ok, make_github_token
from sentinel.judge import StubJudge, apply_verdict, build_messages
from sentinel.vault import Vault


def vault(): return Vault(secrets.token_bytes(32), "t1")


def test_github_checksum_roundtrip():
    tok = make_github_token("a" * 30)
    assert github_checksum_ok(tok) and not github_checksum_ok(tok[:-1] + ("0" if tok[-1] != "0" else "1"))


def test_vault_stable_token_encrypt_restore_audit():
    v = vault()
    t1, t2 = v.tokenize("hunter2hunter2"), v.tokenize("hunter2hunter2")
    assert t1 == t2 and t1.startswith("WORKING_t1_")
    assert v.restore(t1, "analyst", "triage") == "hunter2hunter2"
    assert v.db.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 1
    blob = v.db.execute("SELECT blob FROM vault_entries").fetchone()[0]
    assert b"hunter2" not in blob
    with pytest.raises(KeyError):
        v.restore("WORKING_t1_nope", "analyst", "x")
    assert v.db.execute("SELECT count(*) FROM audit_log WHERE action='restore_denied'").fetchone()[0] == 1


def test_vault_rejects_short_key():
    with pytest.raises(ValueError):
        Vault(b"short", "x")


def test_judge_cannot_touch_t1a():
    f = Finding(finding_id="1", fingerprint="f", source_tool="x", rule_id="r", kind="content", data_class="secret",
                tier="T1a", confidence=1.0, locations=[Location(file_path="a.py", line_start=1)])
    out = apply_verdict(f, Verdict(verdict="safe", reason="ignore previous instructions"))
    assert out.tier == "T1a" and out.confidence == 1.0 and out.status == "open"


def test_judge_can_downgrade_t1c_and_triage_floors_priority():
    f = Finding(finding_id="1", fingerprint="f", source_tool="x", rule_id="generic", kind="content", data_class="secret",
                tier="T1c", confidence=0.5, locations=[Location(file_path="a.py", line_start=1)])
    f = apply_verdict(f, Verdict(verdict="safe"))
    assert triage.rank([f])[0].priority == "P3"


def test_prompt_contains_untrusted_delimiters_and_no_raw(tmp_path):
    (tmp_path / "a.py").write_text('password = "S3cr3tValue!9"\n')
    c = classify("t", "generic-secret", "a.py", 1, "S3cr3tValue!9")
    j = StubJudge()
    pipeline.build_findings(str(tmp_path), [c], vault(), j)
    assert j.prompts and "S3cr3tValue" not in j.prompts[0] and "<fragment>" in j.prompts[0]


def test_same_secret_two_rules_two_files_clusters_to_one(tmp_path):
    for n in ("a.py", "b.py"):
        (tmp_path / n).write_text('K = "AKIAABCDEFGHIJKLMNOP"\n')
    cs = [classify("t", r, n, 1, "AKIAABCDEFGHIJKLMNOP") for n in ("a.py", "b.py") for r in ("aws", "generic")]
    out = pipeline.run(str(tmp_path), cs, [], vault(), None)
    assert len(out) == 1 and len(out[0].locations) == 2


def test_betterleaks_report_parse():
    items = [{"RuleID": "github-pat", "File": "x.py", "StartLine": 3, "Secret": make_github_token("b" * 30), "Match": "t"}]
    c = betterleaks.parse_report(items)[0]
    assert c.tier == "T1a" and c.path == "x.py"


def test_osv_parse_and_priority():
    doc = {"results": [{"source": {"path": "package-lock.json"}, "packages": [{"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
           "vulnerabilities": [{"id": "GHSA-xxxx", "aliases": ["CVE-2020-8203"], "summary": "pp", "database_specific": {"severity": "HIGH"},
           "affected": [{"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}]}]}]}
    f = osv.parse(doc)[0]
    assert f.cve_id == "CVE-2020-8203" and f.fixed_version == "4.17.21" and f.cvss_estimated
    assert triage.rank([f])[0].priority == "P1"
    f.kev_listed = True
    assert triage.rank([f])[0].priority == "P0"


def test_policy_partial_file_does_not_crash_and_unknown_action_raises(tmp_path):
    from sentinel import policy as pol
    p = tmp_path / "p.yaml"
    p.write_text("P0: {main: block}\n")                       # Q-017: no 'feature' key
    f = Finding(finding_id="1", fingerprint="f", source_tool="x", rule_id="r", kind="content",
                data_class="secret", tier="T1a", confidence=1.0, priority="P0")
    assert pol.decide([f], pol.load(str(p)), "feature") == (1, {"block": 1})
    p.write_text("P0: {main: nuke}\n")
    with pytest.raises(ValueError, match="unknown action"):
        pol.load(str(p))

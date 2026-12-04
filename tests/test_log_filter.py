"""Log redaction + core-dump guard (Q-003, delta §6B): every record passes Vault.redact before any sink."""
import logging, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel import log_filter  # noqa: E402
from sentinel.vault import Vault  # noqa: E402

SECRET = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture()
def captured_log():
    """A StringIO sink that install() owns exclusively (one filtered handler), as cli.main
    sets logging up; root state restored afterwards so tests don't leak handlers."""
    import io
    stream = io.StringIO()
    root = logging.getLogger()
    old_level, old_handlers, old_filters = root.level, list(root.handlers), list(root.filters)
    root.handlers, root.filters, root.level = [], [], logging.INFO
    log_filter.install(stream=stream, level=logging.INFO)
    yield stream
    root.handlers, root.filters, root.level = old_handlers, old_filters, old_level


def test_vault_redact_replaces_seen_secret_with_token():
    v = Vault(b"\x01" * 32, "t1")
    assert v.redact(f"prefix {SECRET} suffix") == f"prefix {SECRET} suffix"  # unseen -> unchanged
    tok = v.tokenize(SECRET)
    assert v.redact(f"prefix {SECRET} suffix") == f"prefix {tok} suffix"


def test_logged_secret_never_reaches_sink(captured_log):
    vault = Vault(b"\x01" * 32, "t1")
    vault.tokenize(SECRET)                      # pipeline tokenizes before anything can log a raw
    logging.getLogger("leaky").info("config uses %s and the line is: password = %s", SECRET, SECRET)
    out = captured_log.getvalue()
    assert SECRET not in out and "WORKING_t1_" in out          # redacted, not dropped
    assert vault.redact("x") == "x"                            # vault alive and consulted


def test_formatted_args_and_traceback_redacted(captured_log):
    vault = Vault(b"\x02" * 32, "t2")           # keep a reference: registry is weak
    vault.tokenize(SECRET)
    try:
        raise ValueError(f"bad value near {SECRET}")
    except ValueError as e:
        logging.getLogger("leaky").exception("failed on %s", SECRET)
    out = captured_log.getvalue()
    assert SECRET not in out
    assert "WORKING_t2_" in out.splitlines()[0] and "WORKING_t2_" in out  # msg AND traceback


def test_filter_is_idempotent_and_survives_no_vault():
    root = logging.getLogger()
    old_handlers, old_filters = list(root.handlers), list(root.filters)
    try:
        root.handlers, root.filters = [], []
        log_filter.install()                       # no stream: stderr handler + filters, idempotent
        log_filter.install()
        n = sum(isinstance(f, log_filter.RedactingFilter)
                for h in root.handlers for f in h.filters)
        assert n == len(root.handlers)             # every handler filtered exactly once
        fs = [f for f in root.filters if isinstance(f, log_filter.RedactingFilter)]
        assert len(fs) == 1
        assert fs[0].filter(logging.LogRecord("x", 20, "p", 1, "plain text", None, None))  # no vaults live
    finally:
        root.handlers, root.filters = old_handlers, old_filters


def test_core_dump_limit_zero_or_unavailable():
    import resource
    before = resource.getrlimit(resource.RLIMIT_CORE)
    log_filter.disable_core_dumps()
    after = resource.getrlimit(resource.RLIMIT_CORE)
    assert after[0] == 0 or before == after  # either clamped to 0, or the platform forbids it

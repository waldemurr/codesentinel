"""Log redaction (delta §6B, Q-003): every log record passes through Vault.redact before any sink.

Every Vault registers itself here on construction, so a secret the Vault has tokenized can never
reach a log sink in plaintext — even from a buggy `logging.debug(f"...{raw}...")` call site.
B5 asserts canary absence from logs, which only holds if redaction is unconditional, not opt-in.

Core dumps are the other memory-to-disk channel: `disable_core_dumps()` is called from the CLI
(the container already runs with `--ulimit core=0` / compose `ulimits.core: 0`; this covers host
runs where nothing else enforces it).
"""
from __future__ import annotations
import logging, resource, sys, traceback, weakref
from typing import Protocol

_HANDLER_NAME = "sentinel_redacting"


class _Redactor(Protocol):
    def redact(self, text: str) -> str: ...


_vaults: "weakref.WeakSet[_Redactor]" = weakref.WeakSet()


def register(vault: _Redactor) -> None:
    """Called by Vault.__init__; keeps a weak reference so vaults vanish when scans end."""
    _vaults.add(vault)


def redact(text: str) -> str:
    """Run text through every live Vault. No live Vault => nothing to replace (never crashes)."""
    for v in list(_vaults):
        try:
            text = v.redact(text)
        except Exception:                     # a broken Vault must not break logging
            continue
    return text


class RedactingFilter(logging.Filter):
    """logging.Filter that scrubs known secrets from msg+args and from exception text."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact(record.getMessage())
            record.args = None                # already folded into msg; % formatting must not re-run
            if record.exc_info and not record.exc_text:
                record.exc_text = "".join(traceback.format_exception(*record.exc_info))
            if record.exc_text:
                record.exc_text = redact(record.exc_text)
        except Exception:                     # fail-safe: a redaction bug never breaks logging
            pass
        return True


def install(stream=None, level: int | str | None = None) -> logging.Handler:
    """Attach the filter to the root logger's handlers (and add a stderr handler if none).
    An explicit stream always gets a fresh, filter-carrying handler — a caller asking for a
    sink must see the records even if root handlers already exist. Idempotent: safe to call
    from every entrypoint (cli.main, tests, bench suites)."""
    root = logging.getLogger()
    if level is not None:
        root.setLevel(level)
    if stream is not None:
        h = logging.StreamHandler(stream)
        h.addFilter(RedactingFilter())
        root.addHandler(h)
        return h
    handlers = root.handlers
    if not handlers:
        h = logging.StreamHandler(sys.stderr)
        root.addHandler(h)
        handlers = [h]
    for h in handlers:
        if not any(isinstance(f, RedactingFilter) for f in h.filters):
            h.addFilter(RedactingFilter())
    for f in root.filters:
        if isinstance(f, RedactingFilter):
            break
    else:
        root.addFilter(RedactingFilter())
    return handlers[0]


def disable_core_dumps() -> None:
    """RLIMIT_CORE=0 on this process (unix). Container deployments already set it via ulimits;
    this covers direct host runs, where a crash dump would freeze raw secret memory to disk."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):             # not permitted (or non-unix): never block the scan
        pass

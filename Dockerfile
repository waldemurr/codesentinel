# CodeSentinel scan container (delta §6B, day 1 / gates B13+B14).
# Built on the update box (network OK at build time); at RUN time the container is started
# with --network none (see docker-compose.yml service `scan` / scripts/scan_container.sh).
# strace is included only for the once-per-release B13 verification
# (scripts/check_no_network.sh); the scan path itself never needs it.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends strace \
 && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

# Non-root with a fixed uid so the /work tmpfs can be mounted uid-matched (mode=0700);
# scratch space is a tmpfs mounted at /work; nothing else is writable.
RUN useradd -u 10001 --create-home --shell /usr/sbin/nologin scanner
USER scanner

# Deterministic entry: `sentinel ...`. B13 runs wrap this with strace (see scripts/).
ENTRYPOINT ["sentinel"]

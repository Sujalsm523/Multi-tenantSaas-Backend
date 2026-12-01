"""Entry point: `python -m app.steward.worker`. Runs a cycle every STEWARD_INTERVAL_SECONDS, forever."""

import logging
import signal
import threading
import time
from pathlib import Path

from app.agent.guardrails.config import GuardrailConfig
from app.config import get_settings
from app.steward.cycle import StewardConfigError, build_llm, run_cycle

log = logging.getLogger("steward")


def _touch(path: str) -> None:
    try:
        Path(path).touch()
    except OSError:
        log.error("cannot write heartbeat file %s", path)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines would log every model request
    s = get_settings()
    try:
        llm = build_llm(s)  # fail fast and loudly, instead of looping on a misconfiguration
    except StewardConfigError as exc:
        log.error("steward cannot start: %s", exc)
        return 2
    gcfg = GuardrailConfig.from_settings(s)

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    log.info("steward started: interval=%ss", s.steward_interval_seconds)
    _touch(s.steward_heartbeat_path)
    while not stop.is_set():
        started = time.monotonic()
        try:
            outcomes = run_cycle(s, gcfg, llm, on_progress=lambda: _touch(s.steward_heartbeat_path))
            summary = {o.status: sum(1 for x in outcomes if x.status == o.status) for o in outcomes}
            log.info(
                "cycle done: tenants=%s statuses=%s proposals=%s",
                len(outcomes),
                summary,
                sum(o.proposals for o in outcomes),
            )
        except Exception as exc:  # e.g. the database is down: log and try again next interval
            log.error("cycle failed: %s", type(exc).__name__)
        _touch(s.steward_heartbeat_path)
        stop.wait(max(0.0, s.steward_interval_seconds - (time.monotonic() - started)))
    log.info("steward stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

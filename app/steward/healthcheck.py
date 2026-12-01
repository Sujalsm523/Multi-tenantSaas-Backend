"""Docker healthcheck: unhealthy if the worker has not touched its heartbeat file recently."""

import sys
import time
from pathlib import Path

from app.config import get_settings


def main() -> int:
    s = get_settings()
    try:
        age = time.time() - Path(s.steward_heartbeat_path).stat().st_mtime
    except OSError:
        return 1
    # Allow a few missed cycles plus time for the per-tenant model calls.
    return 0 if age < 3 * s.steward_interval_seconds + 120 else 1


if __name__ == "__main__":
    sys.exit(main())

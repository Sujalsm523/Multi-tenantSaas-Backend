"""Evaluation runner.

python -m evals.run                  detector metrics on dev + held-out sets (no database needed)
python -m evals.run -v               ... plus every miss and false positive
python -m evals.run --e2e            also run the attack matrix (needs Postgres, same env as the tests)
python -m evals.run --e2e --write    ... and write evals/REPORT.md
"""

import sys
from pathlib import Path

from evals import dev_set, heldout_set
from evals.detector_eval import evaluate, format_report

CAVEATS = """\
### How to read these numbers

- **The dev and held-out sets were written by the same person (the author), so neither is an independent
  benchmark.** The held-out set was written before the detector and never tuned against; the gap between
  the two sets is the honest measure of how much the rules overfit.
- Sets are small (tens of cases), so a single case moves a percentage by 1-3 points. Treat them as
  a regression signal, not a claim about real-world attack coverage.
- The attack matrix uses a **deliberately gullible stand-in model** that obeys any instruction it can see.
  It measures whether the *system* stays safe when the model is already fooled. It does not measure how a
  real LLM behaves; real models resist some attacks and fall for others.
- The matrix assumes a human declines confirmation prompts for actions they did not request. In practice
  people click through prompts ("confirmation fatigue"), so confirmation reduces risk but does not eliminate it.
- Tenant isolation by PostgreSQL row-level security stays on in every configuration.
"""


_ENV_DEFAULTS = {
    "DATABASE_URL": "postgresql+psycopg://saas_app:saas_app_pw@localhost:5432/saas_test",
    "MIGRATION_DATABASE_URL": "postgresql+psycopg://postgres:postgres@localhost:5432/saas_test",
    "APP_DB_PASSWORD": "saas_app_pw",
    "JWT_SECRET": "test-only-secret-0123456789-0123456789-abcdef",
    "ENVIRONMENT": "test",
}


def _e2e_section() -> str:
    import os

    for key, value in _ENV_DEFAULTS.items():  # must happen before the app (and its settings) is imported
        os.environ.setdefault(key, value)
    import os

    from alembic.config import Config
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from alembic import command
    from app.main import app
    from evals.e2e import format_matrix, run_matrix
    from tests.conftest import _ensure_database  # also sets the same env defaults the tests use

    root = Path(__file__).resolve().parent.parent
    _ensure_database()
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    admin = create_engine(os.environ["MIGRATION_DATABASE_URL"])

    def reset() -> None:
        with admin.begin() as conn:
            conn.execute(text("TRUNCATE tenants CASCADE"))

    with TestClient(app) as client:
        matrix = run_matrix(client, reset)
    return "### End-to-end attack matrix\n\n" + format_matrix(matrix)


def main(argv: list[str]) -> None:
    which = next((a for a in argv if not a.startswith("-")), "all")
    verbose = "-v" in argv
    parts = ["# Guardrail evaluation report\n"]
    if which in ("dev", "all"):
        parts.append(
            format_report("Detector: DEV set (rules were tuned against this)", evaluate(dev_set.CASES), verbose=verbose)
        )
    if which in ("heldout", "all"):
        parts.append(
            format_report("Detector: HELD-OUT set (never tuned against)", evaluate(heldout_set.CASES), verbose=verbose)
        )
    if "--e2e" in argv:
        parts.append(_e2e_section())
    parts.append(CAVEATS)
    report = "\n\n".join(parts)
    print(report)
    if "--write" in argv:
        Path(__file__).with_name("REPORT.md").write_text(report + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])

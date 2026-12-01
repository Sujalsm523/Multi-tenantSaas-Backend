"""One steward cycle: for every opted-in tenant, run the guarded agent and queue what it proposes.

The steward reuses the exact same AgentRunner, tools and guardrails as POST /agent/chat. Because it
reads project text written by other people, the runner's "write after untrusted data" rule turns every
change it wants into a *pending action*. The cycle stores those as proposals; it never executes them.
"""

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast

from fastapi import Request
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.agent.guardrails.config import GuardrailConfig
from app.agent.llm import LLM, AnthropicLLM, LLMError, NaiveLLM
from app.agent.runner import AgentResult, AgentRunner
from app.agent.tools import ToolContext
from app.audit import record_audit
from app.config import Settings
from app.db import get_engine, new_session
from app.models import StewardProposal, StewardSettings, User
from app.steward.service import NoRequest, store_proposal

log = logging.getLogger("steward")

# The task is fixed text. Project names and descriptions are never pasted into it: the model reads
# them through list_projects, where every result is scanned and wrapped as untrusted data.
TASK = (
    "Review my workspace's projects. For each project that has no description, or whose name is a "
    "near-duplicate of another project, propose a fix by calling update_project. Change nothing else. "
    "If every project is fine, just say so."
)

LOCK_KEY = 0x57_45_41_52_44  # arbitrary constant for the cross-worker advisory lock


@dataclass
class TenantOutcome:
    tenant_id: uuid.UUID
    status: str  # ok | blocked | backlog | error | skipped
    proposals: int = 0


class StewardConfigError(RuntimeError):
    pass


def build_llm(s: Settings) -> LLM:
    if s.llm_provider == "anthropic":
        if not s.anthropic_api_key:
            raise StewardConfigError("LLM_PROVIDER=anthropic but ANTHROPIC_API_KEY is empty")
        return AnthropicLLM(s.anthropic_api_key, s.anthropic_model)
    if s.steward_allow_mock:
        return NaiveLLM()
    raise StewardConfigError("the steward needs a real model: set LLM_PROVIDER=anthropic (or STEWARD_ALLOW_MOCK=true)")


def list_enabled_tenants(s: Settings) -> list[uuid.UUID]:
    """Opted-in, not paused, least-recently-run first so a busy cycle can't starve anyone."""
    db = new_session()
    try:
        db.execute(text("SELECT set_config('app.steward_worker', 'on', true)"))
        stmt = (
            select(StewardSettings.tenant_id)
            .where(StewardSettings.enabled.is_(True), StewardSettings.consecutive_failures < s.steward_max_failures)
            .order_by(StewardSettings.last_run_at.asc().nulls_first())
            .limit(s.steward_max_tenants_per_cycle)
        )
        return list(db.scalars(stmt))
    finally:
        db.close()  # read-only; closing rolls back the transaction-local setting


def _record_outcome(tenant_id: uuid.UUID, s: Settings, *, ok: bool, status: str) -> None:
    """Heartbeat for the tenant, in its own short transaction so a failed run can still be recorded."""
    db = new_session(tenant_id)
    try:
        row = db.get(StewardSettings, tenant_id)
        if row is None:
            return
        row.last_run_at = func.now()
        row.consecutive_failures = 0 if ok else row.consecutive_failures + 1
        row.last_status = status
        if not ok and row.consecutive_failures >= s.steward_max_failures:
            row.last_status = "paused"
            log.error("steward paused for tenant %s after %s consecutive failures", tenant_id, row.consecutive_failures)
        row.updated_at = func.now()
        db.commit()
    finally:
        db.close()


def _run_with_retries(
    make_runner: Callable[[], AgentRunner], s: Settings, sleep: Callable[[float], None]
) -> AgentResult:
    """Retry only provider failures (rate limit, timeout, 5xx) with exponential backoff."""
    for attempt in range(1, s.steward_llm_attempts + 1):
        try:
            return make_runner().run(TASK)
        except LLMError:
            if attempt == s.steward_llm_attempts:
                raise
            delay = s.steward_llm_backoff_seconds * 2 ** (attempt - 1)
            log.warning("model call failed (attempt %s/%s); retrying in %.1fs", attempt, s.steward_llm_attempts, delay)
            sleep(delay)
    raise AssertionError("unreachable")  # pragma: no cover


def run_tenant(
    tenant_id: uuid.UUID, *, llm: LLM, s: Settings, gcfg: GuardrailConfig, sleep: Callable[[float], None] = time.sleep
) -> TenantOutcome:
    db: Session = new_session(tenant_id)
    try:
        cfg_row = db.get(StewardSettings, tenant_id)
        if cfg_row is None or not cfg_row.enabled or cfg_row.service_user_id is None:
            return TenantOutcome(tenant_id, "skipped")
        user = db.scalar(select(User).where(User.id == cfg_row.service_user_id, User.tenant_id == tenant_id))
        if user is None:
            return TenantOutcome(tenant_id, "skipped")

        pending_now = db.scalar(
            select(func.count()).select_from(StewardProposal).where(
                StewardProposal.tenant_id == tenant_id, StewardProposal.status == "pending"
            )
        )  # fmt: skip
        if (pending_now or 0) >= s.steward_max_pending_per_tenant:
            db.close()
            _record_outcome(tenant_id, s, ok=True, status="backlog")  # no model call, no cost
            return TenantOutcome(tenant_id, "backlog")

        request = cast(Request, NoRequest())

        def audit(action: str, detail: dict[str, Any]) -> None:
            record_audit(db, tenant_id=tenant_id, user_id=user.id, action=action, request=request,
                         resource_type="steward", detail=detail)  # fmt: skip

        def make_runner() -> AgentRunner:
            return AgentRunner(llm=llm, cfg=gcfg, ctx=ToolContext(db, user, request), audit=audit)

        result = _run_with_retries(make_runner, s, sleep)

        stored = 0
        for action in result.pending_actions:
            if store_proposal(db, tenant_id=tenant_id, tool=action.tool, args=action.args):
                stored += 1
        if stored or result.status != "ok":
            audit("steward.run", {"status": result.status, "proposals": stored, "tools": result.executed_tools})
        db.commit()
        _record_outcome(tenant_id, s, ok=True, status="ok" if result.status != "blocked" else "blocked")
        return TenantOutcome(tenant_id, "ok" if result.status != "blocked" else "blocked", stored)
    except Exception as exc:  # one tenant's failure must never stop the others
        db.rollback()
        log.error("steward run failed for tenant %s: %s", tenant_id, type(exc).__name__)  # never log message text
        _record_outcome(tenant_id, s, ok=False, status="error")
        return TenantOutcome(tenant_id, "error")
    finally:
        db.close()


def run_cycle(
    s: Settings,
    gcfg: GuardrailConfig,
    llm: LLM,
    *,
    on_progress: Callable[[], None] = lambda: None,
    sleep: Callable[[float], None] = time.sleep,
) -> list[TenantOutcome]:
    """Run one pass. A session-level advisory lock means two workers can never overlap."""
    with get_engine().connect() as lock_conn:
        if not lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK_KEY}).scalar():
            log.warning("another steward cycle holds the lock; skipping this one")
            return []
        try:
            outcomes: list[TenantOutcome] = []
            for tenant_id in list_enabled_tenants(s):
                outcomes.append(run_tenant(tenant_id, llm=llm, s=s, gcfg=gcfg, sleep=sleep))
                on_progress()
            return outcomes
        finally:
            try:
                lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK_KEY})
                lock_conn.commit()
            except Exception:
                lock_conn.invalidate()  # a pooled connection must never keep holding the lock

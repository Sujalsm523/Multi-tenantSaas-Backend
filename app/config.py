from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables (or a local .env file)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: str = "development"

    # Connection used by the API. Must be a NON-superuser role without BYPASSRLS,
    # otherwise PostgreSQL silently skips the row-level security policies.
    database_url: str

    # Refuse to boot with a weak signing key.
    jwt_secret: str = Field(min_length=32)
    jwt_issuer: str = "multitenant-saas"
    jwt_audience: str = "multitenant-saas-api"
    access_token_minutes: int = 15
    refresh_token_days: int = 7

    allow_tenant_registration: bool = True

    # --- AI agent + guardrails
    llm_provider: str = "mock"  # "mock" = offline deterministic demo model | "anthropic"
    anthropic_api_key: str | None = None
    anthropic_model: str = "claude-haiku-5-5"
    agent_max_tool_calls: int = 6
    agent_max_steps: int = 8
    agent_allowed_url_hosts: str = ""  # comma-separated; empty = the agent may not emit external links
    guardrails_input_scan: bool = True
    guardrails_tool_output_scan: bool = True
    guardrails_policy: bool = True
    guardrails_dlp: bool = True

    # --- scheduled steward (app/steward): an unattended worker that PROPOSES changes for humans to approve
    steward_interval_seconds: int = Field(300, ge=5)
    steward_max_tenants_per_cycle: int = Field(20, ge=1)
    steward_max_pending_per_tenant: int = Field(25, ge=1)  # stop calling the model once this many await review
    steward_max_failures: int = Field(5, ge=1)  # consecutive failures before a tenant is paused
    steward_llm_attempts: int = Field(3, ge=1)
    steward_llm_backoff_seconds: float = Field(2.0, ge=0)
    steward_allow_mock: bool = False  # the offline demo model may drive the steward only if this is set
    steward_heartbeat_path: str = "/tmp/steward.heartbeat"

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]

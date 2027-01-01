"""Central configuration. Every knob is an environment variable (12-factor)."""
from __future__ import annotations

from functools import lru_cache

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_JWT = "dev-only-login-secret-change-me-0123456789"
_DEV_CAP = "dev-only-capability-secret-change-me-0123456789"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", populate_by_name=True)

    env: str = "dev"  # dev | prod
    cors_origins: str = "http://localhost:3000"

    # --- data plane -------------------------------------------------------
    database_url: str = "postgresql://copilot:copilot@localhost:5432/copilot"
    # Optional NOLOGIN roles used by sql_query via SET LOCAL ROLE (column-level GRANTs, see migrations/002_roles.sql)
    sql_role_pii: str | None = None
    sql_role_nopii: str | None = None
    redis_url: str | None = None  # Upstash: rediss://default:<pw>@<host>:6379
    checkpoint_backend: str = "postgres"  # postgres | memory

    # --- secrets (API signs capability tokens, MCP server verifies them) ---
    jwt_secret: str = _DEV_JWT
    capability_secret: str = _DEV_CAP
    login_ttl_minutes: int = 480
    capability_ttl_seconds: int = 60

    # --- approvals --------------------------------------------------------
    allow_self_approval: bool = False  # high-risk actions can NEVER be self-approved
    approval_ttl_minutes: int = 30

    # --- LLM (any OpenAI-compatible endpoint; Groq by default) -------------
    llm_mode: str = "live"  # live | demo (offline scripted model, no API key needed)
    llm_api_key: str = Field("", validation_alias=AliasChoices("LLM_API_KEY", "GROQ_API_KEY"))
    llm_base_url: str = "https://api.groq.com/openai/v1"
    llm_model_main: str = "openai/gpt-oss-120b"  # workers + synthesis
    llm_model_fast: str = "openai/gpt-oss-20b"  # supervisor routing + guard classifier
    llm_reasoning_effort: str = "low"  # gpt-oss only: low|medium|high ("" disables)
    llm_max_retries: int = 3
    llm_concurrency: int = 2
    llm_guard_enabled: bool = False  # optional LLM classifier for gray-zone inputs

    # --- MCP --------------------------------------------------------------
    mcp_transport: str = "stdio"  # stdio (spawned by API) | http (separate service)
    mcp_url: str = "http://127.0.0.1:8001/mcp"
    mcp_max_rows: int = Field(default=50, ge=1)

    # --- agent budgets (free-tier friendly) -------------------------------
    max_hops: int = 4
    max_tool_steps: int = 5
    max_result_chars: int = 3500
    max_question_chars: int = 1500
    chat_rate_per_min: int = 10
    login_rate_per_min: int = 8
    injection_strike_limit: int = 3

    @property
    def is_prod(self) -> bool:
        return self.env.lower() == "prod"

    def assert_safe_for_prod(self) -> None:
        if not self.is_prod:
            return
        problems = []
        if self.jwt_secret == _DEV_JWT or len(self.jwt_secret) < 32:
            problems.append("JWT_SECRET must be set to a random value of 32+ chars")
        if self.capability_secret == _DEV_CAP or len(self.capability_secret) < 32:
            problems.append("CAPABILITY_SECRET must be set to a random value of 32+ chars")
        if self.jwt_secret == self.capability_secret:
            problems.append("JWT_SECRET and CAPABILITY_SECRET must differ")
        if self.llm_mode == "live" and not self.llm_api_key:
            problems.append("GROQ_API_KEY / LLM_API_KEY is missing")
        if problems:
            raise RuntimeError("Unsafe production config: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    return Settings()

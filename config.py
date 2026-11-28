"""Runtime configuration, read once from environment variables (see .env.example)."""
from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore", populate_by_name=True)

    # --- AI provider -------------------------------------------------------
    anthropic_api_key: str | None = None
    gemini_api_key: str | None = None
    gemini_model: str = Field(default="gemini-2.5-flash", alias="SOURCEWISE_GEMINI_MODEL")
    # Free-tier keys are not billed, so usage is recorded at $0. Set false on a paid Gemini key.
    gemini_free_tier: bool = Field(default=True, alias="SOURCEWISE_GEMINI_FREE_TIER")
    # "anthropic", "gemini", or "fake" (deterministic, labelled is_demo=true; for local/e2e testing only)
    llm_provider: str = Field(default="anthropic", alias="SOURCEWISE_LLM_PROVIDER")
    model: str = Field(default="claude-opus-5-5", alias="SOURCEWISE_MODEL")
    # Server-side refusal fallback ("default" routes by refusal category). Empty disables.
    fallbacks: str = Field(default="default", alias="SOURCEWISE_FALLBACKS")
    web_search_tool: str = Field(default="web_search_20260209", alias="SOURCEWISE_WEB_SEARCH_TOOL")
    web_fetch_tool: str = Field(default="web_fetch_20260209", alias="SOURCEWISE_WEB_FETCH_TOOL")
    # The Android client times out reads at 45 s by default, so stay below that.
    llm_timeout_s: float = Field(default=40.0, alias="SOURCEWISE_LLM_TIMEOUT_S")
    max_output_tokens: int = Field(default=8000, alias="SOURCEWISE_MAX_OUTPUT_TOKENS")

    # --- URL / threat intelligence ----------------------------------------
    google_safe_browsing_api_key: str | None = None
    urlhaus_auth_key: str | None = None
    url_fetch_enabled: bool = Field(default=True, alias="SOURCEWISE_URL_FETCH")  # redirect expansion
    rdap_enabled: bool = Field(default=True, alias="SOURCEWISE_RDAP")
    url_check_timeout_s: float = Field(default=6.0, alias="SOURCEWISE_URL_CHECK_TIMEOUT_S")

    # --- Access control ------------------------------------------------------
    # Comma-separated bearer tokens the apps may use. Empty = open (development only).
    api_tokens: str = Field(default="", alias="SOURCEWISE_API_TOKENS")
    admin_token: str | None = Field(default=None, alias="SOURCEWISE_ADMIN_TOKEN")
    cors_origin_regex: str = Field(
        default=r"^(chrome-extension://[a-p]{32}|http://localhost(:\d+)?)$",
        alias="SOURCEWISE_CORS_ORIGIN_REGEX",
    )
    rate_limit_per_minute: int = Field(default=20, alias="SOURCEWISE_RATE_LIMIT_PER_MINUTE")
    daily_budget_usd: float = Field(default=0.0, alias="SOURCEWISE_DAILY_BUDGET_USD")  # 0 = no cap

    # --- Storage / privacy -------------------------------------------------
    db_path: str = Field(default="data/usage.db", alias="SOURCEWISE_DB_PATH")
    conversation_ttl_s: int = Field(default=7200, alias="SOURCEWISE_CONVERSATION_TTL_S")
    max_image_bytes: int = Field(default=6 * 1024 * 1024, alias="SOURCEWISE_MAX_IMAGE_BYTES")
    max_text_chars: int = Field(default=20000, alias="SOURCEWISE_MAX_TEXT_CHARS")

    @property
    def tokens(self) -> set[str]:
        return {t.strip() for t in self.api_tokens.split(",") if t.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()

import os
from functools import lru_cache


class Settings:
    def __init__(self) -> None:
        self.database_url = os.environ["DATABASE_URL"]  # use the autopwn_app role
        # Secure cookies are the default. Set COOKIE_SECURE=false only for plain-http local dev.
        self.cookie_secure = os.getenv("COOKIE_SECURE", "true").lower() != "false"
        self.session_ttl = int(os.getenv("SESSION_TTL_HOURS", "8")) * 3600


@lru_cache
def get_settings() -> Settings:
    return Settings()


class EngineSettings:
    """Worker-side settings for the Autopwn-AI engine."""

    def __init__(self) -> None:
        self.engine_bin = os.getenv("ENGINE_BIN", "autopwnai")
        # One directory holding the engine's config, keys, memory and runs (its AUTOPWN_HOME).
        self.engine_home = os.environ["ENGINE_HOME"]
        self.jobs_dir = os.getenv("JOBS_DIR", "./jobs")
        self.job_timeout = int(os.getenv("JOB_TIMEOUT_SECONDS", "3600"))
        # Extra env vars the engine may see (e.g. a provider key). DATABASE_URL is never passed.
        self.passthrough = [k for k in os.getenv("ENGINE_PASSTHROUGH_ENV", "").split(",") if k.strip()]

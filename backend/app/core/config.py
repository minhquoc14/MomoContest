"""Cấu hình ứng dụng. Mọi bí mật đọc từ biến môi trường (xem .env.example)."""
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=BASE_DIR / ".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    database_url: str = "postgresql+psycopg://stn:stn_dev_pw@127.0.0.1:5433/santannguon"
    jwt_secret: str = "dev-only-change-me"
    jwt_ttl_minutes: int = 60 * 12
    cors_origins: str = "http://localhost:3000"

    # Lưu trữ
    data_dir: Path = BASE_DIR / "data"

    # AI
    ai_provider: str = "openai"  # openai | anthropic | none
    openai_api_key: str | None = None
    openai_vision_model: str = "gpt-4.1-mini"
    openai_reasoning_model: str = "gpt-4.1-mini"
    anthropic_api_key: str | None = None
    anthropic_model: str = "claude-opus-5-5"
    ai_timeout_seconds: int = 90

    # CT
    certstream_url: str = "ws://127.0.0.1:8089/domains-only"
    crtsh_timeout_seconds: int = 45
    crtsh_retries: int = 2

    # Giới hạn quét
    scan_max_candidates: int = 10
    scan_lookback_days: int = 30
    collect_timeout_ms: int = 20000
    collect_max_redirects: int = 5
    collect_max_html_bytes: int = 2_000_000
    apk_max_bytes: int = 60_000_000
    lookalike_threshold: float = 0.5

    # Tra cứu tuỳ chọn
    malwarebazaar_api_key: str | None = None

    # Tài khoản demo (chỉ tạo khi seed)
    demo_username: str = "giamkhao"
    demo_password: str | None = None

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.evidence_dir.mkdir(parents=True, exist_ok=True)
    s.quarantine_dir.mkdir(parents=True, exist_ok=True)
    return s

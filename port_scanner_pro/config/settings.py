import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from pydantic import BaseModel, Field


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


class ScannerConfig(BaseModel):
    """Configuration model for port scanner."""
    
    # Threading
    num_threads: int = Field(default=100, ge=1, le=500)
    
    # Timeout settings (seconds)
    connection_timeout: float = Field(default=1.0, gt=0)
    
    # Port scanning
    start_port: int = Field(default=1, ge=1)
    end_port: int = Field(default=65535, le=65535)
    
    # Behavior
    show_closed_ports: bool = False
    timeout_per_port: float = Field(default=0.5, gt=0)
    
    class Config:
        validate_assignment = True


# Default configuration
DEFAULT_CONFIG = ScannerConfig()


class MailConfig(BaseModel):
    """Configuration model for email verification delivery."""

    smtp_host: str = Field(default="")
    smtp_port: int = Field(default=587, ge=1)
    smtp_username: str = Field(default="")
    smtp_password: str = Field(default="")
    smtp_use_tls: bool = True
    smtp_use_ssl: bool = False
    mail_from: str = Field(default="no-reply@clarasecurityscanner.local")
    app_base_url: str = Field(default="http://127.0.0.1:5000")

    @property
    def is_configured(self) -> bool:
        return bool(self.smtp_host and self.smtp_username and self.smtp_password and self.mail_from)


def load_mail_config() -> MailConfig:
    smtp_username = _first_env_value("SMTP_USERNAME", "MAIL_USERNAME", "EMAIL_HOST_USER")
    smtp_host = _first_env_value("SMTP_HOST", "MAIL_SERVER", "MAIL_HOST", "EMAIL_HOST")
    mail_from = (
        _first_env_value("MAIL_FROM", "MAIL_FROM_ADDRESS", "MAIL_DEFAULT_SENDER", "DEFAULT_FROM_EMAIL")
        or smtp_username
        or "no-reply@clarasecurityscanner.local"
    )
    encryption = _first_env_value("MAIL_ENCRYPTION").lower()
    app_base_url = _first_env_value("APP_BASE_URL", "BASE_URL", default="http://127.0.0.1:5000").rstrip("/")
    return MailConfig(
        smtp_host=smtp_host,
        smtp_port=int(_first_env_value("SMTP_PORT", "MAIL_PORT", "EMAIL_PORT", default="587")),
        smtp_username=smtp_username,
        smtp_password=_first_env_value("SMTP_PASSWORD", "MAIL_PASSWORD", "EMAIL_HOST_PASSWORD"),
        smtp_use_tls=_env_bool("SMTP_USE_TLS", "MAIL_USE_TLS", "EMAIL_USE_TLS", default=encryption != "ssl"),
        smtp_use_ssl=_env_bool("SMTP_USE_SSL", "MAIL_USE_SSL", "EMAIL_USE_SSL", default=encryption == "ssl"),
        mail_from=mail_from,
        app_base_url=app_base_url or "http://127.0.0.1:5000",
    )


def _first_env_value(*names: str, default: str = "") -> str:
    for name in names:
        value = os.environ.get(name)
        if value is not None and value.strip():
            return value.strip()
    return default


def _env_bool(*names: str, default: bool = False) -> bool:
    value = _first_env_value(*names)
    if not value:
        return default
    return value.lower() in {"1", "true", "yes", "on"}

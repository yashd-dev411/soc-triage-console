"""Configuration loading and validation.

One YAML file holds every setting. Environment variables may be referenced as
``${NAME}`` inside string values, which keeps secrets out of the file.
"""

from __future__ import annotations

import copy
import os
import re
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = PROJECT_ROOT / "config.yaml"
EXAMPLE_CONFIG = PROJECT_ROOT / "config.example.yaml"
ENV_REF = re.compile(r"\$\{([A-Z][A-Z0-9_]*)\}")

SEVERITIES = ("critical", "high", "medium", "low")
VERDICTS = ("true_positive", "false_positive", "needs_investigation")
CLOSE_REASONS = (
    "confirmed_incident",
    "benign_activity",
    "duplicate",
    "insufficient_evidence",
    "escalated",
    "other",
)


class ConfigError(RuntimeError):
    """Raised when the configuration file is missing, invalid or unsafe."""


class AppSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = "CehPoint SOC Triage"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    timezone: str = "Asia/Kolkata"
    session_hours: int = Field(default=12, ge=1, le=168)
    secure_cookies: bool = False
    log_level: str = "INFO"

    @field_validator("timezone")
    @classmethod
    def _known_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"unknown timezone {value!r}") from exc
        return value

    @field_validator("log_level")
    @classmethod
    def _log_level(cls, value: str) -> str:
        level = value.upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("log_level must be DEBUG, INFO, WARNING, ERROR or CRITICAL")
        return level


class DatabaseSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = "sqlite:///data/soc.db"

    @model_validator(mode="after")
    def _supported(self) -> "DatabaseSection":
        if not self.url.startswith(("sqlite:///", "postgresql://", "postgresql+psycopg://")):
            raise ValueError("database.url must start with sqlite:/// or postgresql://")
        return self


class IngestSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    upload_max_mb: int = Field(default=32, ge=1, le=512)
    assume_year: int = Field(default=0, ge=0, le=9999)
    auto_triage: bool = True


class RulesSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dir: str = "data/rules"


class ModelSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_url: str = "http://127.0.0.1:8080/v1"
    name: str = "qwen2.5-1.5b-instruct"
    api_key: str = ""
    timeout_seconds: int = Field(default=90, ge=5, le=600)
    health_timeout_seconds: int = Field(default=4, ge=1, le=60)
    max_run_seconds: int = Field(default=240, ge=10, le=1800)
    max_tool_calls: int = Field(default=6, ge=1, le=12)
    max_completion_tokens: int = Field(default=900, ge=128, le=8192)
    temperature: float = Field(default=0.1, ge=0.0, le=1.5)

    @property
    def enabled(self) -> bool:
        return bool(self.base_url.strip())


class TriageSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confidence_review_below: float = Field(default=0.6, ge=0.0, le=1.0)


class ReportsSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dir: str = "reports/generated"


class LoggingSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str = "logs/soc.log"
    max_bytes: int = Field(default=5_000_000, ge=0)
    backups: int = Field(default=3, ge=0, le=20)


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app: AppSection = AppSection()
    database: DatabaseSection = DatabaseSection()
    ingest: IngestSection = IngestSection()
    rules: RulesSection = RulesSection()
    model: ModelSection = ModelSection()
    triage: TriageSection = TriageSection()
    reports: ReportsSection = ReportsSection()
    logging: LoggingSection = LoggingSection()


class Settings:
    """Validated configuration plus resolved project paths."""

    def __init__(self, config: Config, path: Path, root: Path):
        self.config = config
        self.path = path
        self.root = root
        self._resolve_paths()

    def _resolve_paths(self) -> None:
        cfg = self.config
        cfg.rules.dir = str(self.resolve(cfg.rules.dir))
        cfg.reports.dir = str(self.resolve(cfg.reports.dir))
        cfg.logging.file = str(self.resolve(cfg.logging.file))
        cfg.database.url = self.resolve_database_url(cfg.database.url)

    def resolve(self, value: str) -> Path:
        path = Path(os.path.expanduser(value))
        return path if path.is_absolute() else (self.root / path).resolve()

    def resolve_database_url(self, url: str) -> str:
        if not url.startswith("sqlite:///"):
            return url
        raw = url[len("sqlite:///") :]
        if raw.startswith("/"):
            return url
        return "sqlite:///" + str((self.root / raw).resolve())

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.config.app.timezone)

    @property
    def is_local_only(self) -> bool:
        return self.config.app.host in {"127.0.0.1", "localhost", "::1"}

    def public_dict(self) -> dict[str, Any]:
        """Configuration safe to show in the console (no secrets)."""
        data = self.config.model_dump()
        data["model"]["api_key"] = "set" if data["model"]["api_key"] else "not set"
        return data


def _expand_env(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _expand_env(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand_env(item) for item in value]
    if isinstance(value, str):
        return ENV_REF.sub(lambda match: os.environ.get(match.group(1), ""), value)
    return value


def load_config(path: str | Path | None = None, *, require_file: bool = False) -> Settings:
    chosen = Path(path or os.environ.get("SOC_CONFIG", DEFAULT_CONFIG))
    if not chosen.is_absolute():
        chosen = (PROJECT_ROOT / chosen).resolve()
    if chosen.exists():
        source = chosen
    elif EXAMPLE_CONFIG.exists() and not require_file:
        source = EXAMPLE_CONFIG
    else:
        raise ConfigError(
            f"Configuration file not found: {chosen}. "
            "Copy config.example.yaml to config.yaml and edit it."
        )

    try:
        raw = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source.name} is not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{source.name} must contain a YAML mapping at the top level")

    try:
        config = Config.model_validate(_expand_env(copy.deepcopy(raw)))
    except Exception as exc:  # pydantic ValidationError, kept readable for the console log
        raise ConfigError(f"Invalid configuration in {source.name}:\n{exc}") from exc

    settings = Settings(config, source, PROJECT_ROOT)
    _apply_env_overrides(settings)
    _check_paths(settings)
    return settings


def _apply_env_overrides(settings: Settings) -> None:
    cfg = settings.config
    mapping: dict[str, tuple[Any, str]] = {
        "SOC_HOST": (cfg.app, "host"),
        "SOC_PORT": (cfg.app, "port"),
        "SOC_TIMEZONE": (cfg.app, "timezone"),
        "SOC_DATABASE_URL": (cfg.database, "url"),
        "SOC_MODEL_BASE_URL": (cfg.model, "base_url"),
        "SOC_MODEL_NAME": (cfg.model, "name"),
        "SOC_MODEL_API_KEY": (cfg.model, "api_key"),
        "SOC_AUTO_TRIAGE": (cfg.ingest, "auto_triage"),
        "SOC_LOG_LEVEL": (cfg.app, "log_level"),
    }
    for env_name, (target, attr) in mapping.items():
        if env_name not in os.environ:
            continue
        raw = os.environ[env_name]
        current = getattr(target, attr)
        if isinstance(current, bool):
            value: Any = raw.strip().lower() in {"1", "true", "yes", "on"}
        elif isinstance(current, int):
            try:
                value = int(raw)
            except ValueError as exc:
                raise ConfigError(f"{env_name} must be an integer") from exc
        else:
            value = raw
        setattr(target, attr, value)
    # Re-validate the fields touched above.
    cfg.app = AppSection.model_validate(cfg.app.model_dump())
    cfg.database = DatabaseSection.model_validate(cfg.database.model_dump())
    cfg.model = ModelSection.model_validate(cfg.model.model_dump())
    settings._resolve_paths()


def _check_paths(settings: Settings) -> None:
    for label, path in (
        ("rules.dir", Path(settings.config.rules.dir)),
        ("reports.dir", Path(settings.config.reports.dir)),
        ("logging.file", Path(settings.config.logging.file).parent),
    ):
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ConfigError(f"Cannot create {label} at {path}: {exc}") from exc
    if settings.config.database.url.startswith("sqlite:///"):
        db_path = Path(settings.config.database.url[len("sqlite:///") :])
        db_path.parent.mkdir(parents=True, exist_ok=True)
    if Path(settings.config.rules.dir) == settings.root / "data" / "rules":
        pass

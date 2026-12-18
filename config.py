"""Application configuration with environment-backed secrets and safe testing limits."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def _load_or_create_instance_key(env_var: str, filename: str, generator) -> str:
    """Return a secret from environment or persist a generated local instance key."""
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return env_val

    instance_dir = _ensure_dir(BASE_DIR / "instance")
    key_path = instance_dir / filename
    if key_path.exists():
        stored = key_path.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    generated = generator()
    key_path.write_text(generated, encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return generated


class Config:
    """Base application configuration."""

    BASE_DIR = BASE_DIR
    INSTANCE_DIR = _ensure_dir(BASE_DIR / "instance")
    EVIDENCE_DIR = _ensure_dir(BASE_DIR / "evidence")
    REPORTS_DIR = _ensure_dir(BASE_DIR / "reports")

    SECRET_KEY = _load_or_create_instance_key(
        "SECRET_KEY",
        ".secret_key",
        lambda: secrets.token_hex(32),
    )
    CREDENTIAL_ENCRYPTION_KEY = _load_or_create_instance_key(
        "CREDENTIAL_ENCRYPTION_KEY",
        ".fernet_key",
        lambda: Fernet.generate_key().decode("ascii"),
    )

    SQLALCHEMY_DATABASE_URI = (
        os.environ.get("DATABASE_URL")
        or f"sqlite:///{(INSTANCE_DIR / 'assessment.db').as_posix()}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024

    MAX_TEST_IDS_PER_RUN = max(1, min(10, int(os.environ.get("MAX_TEST_IDS_PER_RUN", "10"))))
    DEFAULT_REQUEST_TIMEOUT = max(1, min(30, int(os.environ.get("DEFAULT_REQUEST_TIMEOUT", "10"))))
    DEFAULT_REQUEST_DELAY = max(0.0, float(os.environ.get("DEFAULT_REQUEST_DELAY", "0.5")))
    MAX_CONSECUTIVE_ERRORS = max(1, int(os.environ.get("MAX_CONSECUTIVE_ERRORS", "3")))
    ALLOW_PRIVATE_LAB_TARGETS = (
        os.environ.get("ALLOW_PRIVATE_LAB_TARGETS", "true").strip().lower() == "true"
    )


class TestingConfig(Config):
    """Isolated configuration for automated pytest execution."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SECRET_KEY = secrets.token_hex(32)
    CREDENTIAL_ENCRYPTION_KEY = Fernet.generate_key().decode("ascii")
    DEFAULT_REQUEST_DELAY = 0.0

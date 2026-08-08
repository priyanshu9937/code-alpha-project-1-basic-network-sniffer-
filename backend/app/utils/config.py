import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv()


def _get_env(key: str, default: Any = None) -> Any:
    return os.getenv(key, default)


@dataclass
class Settings:
    HOST: str = _get_env("HOST", "0.0.0.0")
    PORT: int = int(_get_env("PORT", 8000))
    MAX_PACKET_BUFFER: int = int(_get_env("MAX_PACKET_BUFFER", 1000))
    MAX_REPORT_SIZE: int = int(_get_env("MAX_REPORT_SIZE", 5000))
    LOG_LEVEL: str = _get_env("LOG_LEVEL", "INFO")
    CAPTURE_DIRECTORY: str = _get_env("CAPTURE_DIRECTORY", "backend/captures")
    REPORT_DIRECTORY: str = _get_env("REPORT_DIRECTORY", "backend/reports")


settings = Settings()

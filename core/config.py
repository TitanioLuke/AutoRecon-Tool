from pathlib import Path

from dotenv import load_dotenv
import os

# Load .env if present (silently skip if missing)
_env_path = Path(__file__).parent.parent / ".env"
load_dotenv(dotenv_path=_env_path, override=False)


def _bool(key: str, default: bool) -> bool:
    val = os.getenv(key, str(default)).strip().lower()
    return val in ("1", "true", "yes")


class Config:
    allow_active_scan: bool    = _bool("ALLOW_ACTIVE_SCAN",    True)
    allow_private_targets: bool = _bool("ALLOW_PRIVATE_TARGETS", True)
    allow_public_targets: bool  = _bool("ALLOW_PUBLIC_TARGETS",  False)

    nvd_api_key: str  = os.getenv("NVD_API_KEY", "").strip()
    output_dir: str   = os.getenv("OUTPUT_DIR",  "reports/output").strip()
    log_level: str    = os.getenv("LOG_LEVEL",   "INFO").strip().upper()
    log_file: str     = os.getenv("LOG_FILE",    "").strip()


config = Config()

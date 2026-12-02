"""Environment-backed settings for collection and API services."""
import os

from dotenv import load_dotenv

load_dotenv()


def _get(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


NVD_API_KEY = _get("NVD_API_KEY")
NVD_LOOKBACK_HOURS = int(_get("NVD_LOOKBACK_HOURS", "26"))
NVD_MIN_CVSS = float(_get("NVD_MIN_CVSS", "0"))

NUCLEI_LOOKBACK_HOURS = int(_get("NUCLEI_LOOKBACK_HOURS", "26"))

HACKERONE_API_USERNAME = _get("HACKERONE_API_USERNAME")
HACKERONE_API_TOKEN = _get("HACKERONE_API_TOKEN")
HACKTIVITY_LOOKBACK_HOURS = int(_get("HACKTIVITY_LOOKBACK_HOURS", "26"))

BACKFILL_DAYS = int(_get("BACKFILL_DAYS", "90"))
EPSS_MAX_CVES_PER_RUN = int(_get("EPSS_MAX_CVES_PER_RUN", "1000"))
API_RATE_LIMIT = _get("API_RATE_LIMIT", "60/minute")
ALLOWED_ORIGINS = tuple(
    origin.strip().rstrip("/")
    for origin in _get("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
)

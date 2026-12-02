"""FIRST.org EPSS score adapter; scores are kept separate from CVSS."""
import random
import time
from typing import Any, Iterable

import requests

from items import Item, Metric

API_URL = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 100
MAX_RETRIES = 5


def _request(params: dict[str, str]) -> dict[str, Any]:
    for attempt in range(MAX_RETRIES):
        try:
            response = requests.get(API_URL, params=params, timeout=30)
        except requests.RequestException:
            if attempt == MAX_RETRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 30) + random.random())
            continue
        if response.status_code in {429, 500, 502, 503, 504}:
            if attempt == MAX_RETRIES - 1:
                response.raise_for_status()
            retry_after = response.headers.get("Retry-After")
            delay = float(retry_after) if retry_after and retry_after.isdigit() else 2 ** attempt
            time.sleep(min(delay, 60) + random.random())
            continue
        response.raise_for_status()
        return response.json()
    raise RuntimeError("EPSS request retry limit exceeded")


def fetch_recent(cve_ids: Iterable[str]) -> list[Item]:
    identifiers = sorted({value.strip().upper() for value in cve_ids if value.strip()})
    result: list[Item] = []
    for offset in range(0, len(identifiers), BATCH_SIZE):
        batch = identifiers[offset:offset + BATCH_SIZE]
        data = _request({"cve": ",".join(batch)})
        for entry in data.get("data", []):
            cve_id = str(entry.get("cve") or "").upper()
            if not cve_id:
                continue
            score = float(entry["epss"])
            percentile = float(entry["percentile"]) if entry.get("percentile") else None
            score_date = str(entry.get("date") or "")
            result.append(Item(
                id=f"epss:{cve_id}",
                source="EPSS",
                title=f"EPSS estimate for {cve_id}",
                url=f"https://www.first.org/epss/",
                published_at="",
                source_updated_at=f"{score_date}T00:00:00+00:00" if score_date else "",
                description=(
                    "EPSS estimates the probability of exploitation; "
                    "it is not evidence that exploitation occurred."
                ),
                cve_id=cve_id,
                references=["https://www.first.org/epss/"],
                metrics=[Metric(
                    metric_version="EPSS",
                    score=score,
                    metric_source="epss",
                )],
                source_metadata={
                    "score_date": score_date or None,
                    "percentile": percentile,
                },
            ))
    return result

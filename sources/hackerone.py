"""Adapter for HackerOne's authenticated, publicly disclosed Hacktivity feed."""
from datetime import datetime, timedelta, timezone
import random
import time
from typing import Any
from urllib.parse import urlsplit

import requests

import config
from items import Item

API_URL = "https://api.hackerone.com/v1/hackers/hacktivity"
MAX_PAGES = 100
MAX_RETRIES = 5


def _get_nested(value: Any, *path: str) -> Any:
    current = value
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _request(url: str, params: dict[str, Any] | None) -> dict[str, Any]:
    for attempt in range(MAX_RETRIES):
        try:
            response = requests.get(
                url,
                params=params,
                auth=(config.HACKERONE_API_USERNAME, config.HACKERONE_API_TOKEN),
                headers={"Accept": "application/json"},
                timeout=30,
            )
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
    raise RuntimeError("HackerOne request retry limit exceeded")


def _next_page_url(data: dict[str, Any]) -> str | None:
    next_url = _get_nested(data, "links", "next")
    if not next_url:
        return None
    parsed = urlsplit(str(next_url))
    if parsed.scheme != "https" or parsed.hostname != "api.hackerone.com":
        raise ValueError("HackerOne returned an invalid pagination URL")
    return str(next_url)


def _items_from_page(data: dict[str, Any]) -> list[Item]:
    result: list[Item] = []
    for entry in data.get("data", []):
        if not isinstance(entry, dict):
            continue
        attrs = entry.get("attributes", {})
        if not isinstance(attrs, dict):
            continue
        report_id = entry.get("id")
        if not report_id:
            continue
        title = attrs.get("title") or "(untitled public report)"
        url = attrs.get("url") or f"https://hackerone.com/reports/{report_id}"
        severity = str(attrs.get("severity_rating") or "").casefold()
        cwe_value = attrs.get("cwe")
        cwe = [str(cwe_value)] if isinstance(cwe_value, str) and cwe_value else []
        program_name = (
            _get_nested(entry, "relationships", "program", "name")
            or _get_nested(entry, "relationships", "program", "data", "attributes", "name")
            or ""
        )
        summary = (
            _get_nested(entry, "relationships", "report_generated_content", "hacktivity_summary")
            or _get_nested(
                entry,
                "relationships",
                "report_generated_content",
                "data",
                "attributes",
                "hacktivity_summary",
            )
            or ""
        )
        disclosed_at = attrs.get("disclosed_at") or ""
        extra_parts = [str(value) for value in (program_name, *cwe) if value]
        bounty = attrs.get("total_awarded_amount")
        if bounty is not None:
            extra_parts.append(f"${bounty}")
        result.append(Item(
            id=f"h1:{report_id}",
            source="HackerOne",
            title=str(title),
            url=str(url),
            published_at=str(disclosed_at),
            source_updated_at=str(attrs.get("last_modified_at") or ""),
            severity=severity,
            description=str(summary),
            technique=", ".join(cwe),
            extra=" · ".join(extra_parts),
            cwe=cwe,
            references=[str(url)],
            source_metadata={
                "report_id": str(report_id),
                "program": str(program_name) if program_name else None,
                "bounty": bounty,
                "disclosed": True,
            },
        ))
    return result


def fetch_since(since: datetime) -> list[Item]:
    if not (config.HACKERONE_API_USERNAME and config.HACKERONE_API_TOKEN):
        raise RuntimeError("HackerOne credentials are required to collect this source")
    if since.tzinfo is None:
        raise ValueError("HackerOne start time must include a timezone")
    since = since.astimezone(timezone.utc)
    params: dict[str, Any] | None = {
        "page[size]": 100,
        "sort": "-disclosed_at",
        "queryString": f"disclosed:true AND disclosed_at:>={since.strftime('%m-%d-%Y')}",
    }
    url = API_URL
    items: list[Item] = []
    for page_number in range(MAX_PAGES):
        data = _request(url, params)
        items.extend(_items_from_page(data))
        url = _next_page_url(data) or ""
        if not url:
            return items
        params = None
    raise RuntimeError(f"HackerOne pagination exceeded {MAX_PAGES} pages")


def fetch_recent(hours: int | None = None) -> list[Item]:
    lookback = hours or config.HACKTIVITY_LOOKBACK_HOURS
    return fetch_since(datetime.now(timezone.utc) - timedelta(hours=lookback))

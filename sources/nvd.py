"""NVD CVE API 2.0 adapter with bounded date windows and pagination."""
from datetime import datetime, timedelta, timezone
import random
import re
import time
from typing import Any

import requests

import config
from items import AffectedProduct, Item, Metric

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_WINDOW = timedelta(days=120)
PAGE_SIZE = 2000
MAX_RETRIES = 5


def _headers() -> dict[str, str]:
    return {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}


def _request(params: dict[str, Any]) -> dict[str, Any]:
    for attempt in range(MAX_RETRIES):
        try:
            response = requests.get(API_URL, params=params, headers=_headers(), timeout=40)
        except requests.RequestException:
            if attempt == MAX_RETRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 30) + random.random())
            continue

        if response.status_code in {403, 429, 500, 502, 503, 504}:
            if attempt == MAX_RETRIES - 1:
                response.raise_for_status()
            retry_after = response.headers.get("Retry-After")
            delay = float(retry_after) if retry_after and retry_after.isdigit() else 2 ** attempt
            time.sleep(min(delay, 60) + random.random())
            continue
        response.raise_for_status()
        return response.json()
    raise RuntimeError("NVD request retry limit exceeded")


def _cvss_metrics(cve: dict[str, Any]) -> list[Metric]:
    metrics: list[Metric] = []
    metric_keys = (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    )
    for key, version in metric_keys:
        for entry in cve.get("metrics", {}).get(key, []):
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            if score is None:
                continue
            severity = entry.get("baseSeverity") or data.get("baseSeverity") or ""
            metrics.append(Metric(
                metric_version=data.get("version") or version,
                score=float(score),
                metric_source=(entry.get("source") or "nvd").casefold(),
                severity=severity.casefold(),
                vector=data.get("vectorString") or "",
            ))
    return metrics


def _description(cve: dict[str, Any]) -> str:
    for description in cve.get("descriptions", []):
        if description.get("lang") == "en":
            return description.get("value", "")
    return ""


def _weaknesses(cve: dict[str, Any]) -> list[str]:
    values = []
    for weakness in cve.get("weaknesses", []):
        for description in weakness.get("description", []):
            if description.get("lang") == "en" and description.get("value"):
                values.append(description["value"])
    return sorted(set(values))


def _references(cve: dict[str, Any]) -> list[str]:
    return list(dict.fromkeys(
        reference["url"]
        for reference in cve.get("references", [])
        if reference.get("url")
    ))


def _cpe_matches(cve: dict[str, Any]) -> list[AffectedProduct]:
    products: list[AffectedProduct] = []

    def walk(node: dict[str, Any]) -> None:
        for match in node.get("cpeMatch", []):
            criteria = match.get("criteria")
            if not criteria:
                continue
            start = match.get("versionStartIncluding")
            if start is None and match.get("versionStartExcluding") is not None:
                start = "excluding:" + match["versionStartExcluding"]
            end = match.get("versionEndIncluding")
            if end is None and match.get("versionEndExcluding") is not None:
                end = "excluding:" + match["versionEndExcluding"]
            products.append(AffectedProduct(
                version_start=start or "",
                version_end=end or "",
                cpe_name=criteria,
                is_vulnerable=match.get("vulnerable"),
            ))
        for child in node.get("children", []):
            walk(child)

    for configuration in cve.get("configurations", []):
        for node in configuration.get("nodes", []):
            walk(node)
    unique = {
        (
            product.cpe_name,
            product.version_start,
            product.version_end,
            product.is_vulnerable,
        ): product
        for product in products
    }
    return list(unique.values())


def _vulnerability_status(value: str | None) -> str:
    status = (value or "").casefold().replace(" ", "_")
    if status in {"rejected", "awaiting_analysis"}:
        return status
    if status in {"analyzed", "modified", "received", "published"}:
        return "published"
    return "unknown"


def _item_from_cve(cve: dict[str, Any], apply_min_cvss: bool = True) -> Item | None:
    cve_id = cve.get("id")
    if not cve_id:
        return None

    metrics = _cvss_metrics(cve)
    preferred = metrics[0] if metrics else None
    cvss = preferred.score if preferred else None
    severity = preferred.severity if preferred else ""
    if apply_min_cvss and cvss is not None and cvss < config.NVD_MIN_CVSS:
        return None

    weaknesses = _weaknesses(cve)
    references = _references(cve)
    technique = []
    if weaknesses:
        technique.append("Weakness (CWE): " + ", ".join(weaknesses))
    if preferred and preferred.vector:
        technique.append(f"CVSS vector: {preferred.vector}")
    if references:
        technique.append("References:\n" + "\n".join(references))

    return Item(
        id=f"cve:{cve_id}",
        source="NVD",
        title=cve_id,
        url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        published_at=cve.get("published", ""),
        severity=severity,
        cvss=cvss,
        description=_description(cve),
        technique="\n".join(technique),
        cve_id=cve_id,
        source_updated_at=cve.get("lastModified", ""),
        vulnerability_status=_vulnerability_status(cve.get("vulnStatus")),
        cwe=weaknesses,
        references=references,
        affected_products=_cpe_matches(cve),
        metrics=metrics,
    )


def _fetch_window(
    start: datetime,
    end: datetime,
    date_kind: str,
    apply_min_cvss: bool = True,
) -> list[Item]:
    start = start.astimezone(timezone.utc)
    end = end.astimezone(timezone.utc)
    if start >= end:
        raise ValueError("NVD date window start must be before end")
    if end - start > MAX_WINDOW:
        raise ValueError("NVD date windows cannot exceed 120 days")
    if date_kind not in {"pub", "mod"}:
        raise ValueError("date_kind must be 'pub' or 'mod'")

    start_key, end_key = (
        ("pubStartDate", "pubEndDate")
        if date_kind == "pub"
        else ("lastModStartDate", "lastModEndDate")
    )
    params: dict[str, Any] = {
        start_key: start.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        end_key: end.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "resultsPerPage": PAGE_SIZE,
        "startIndex": 0,
    }
    items: list[Item] = []
    total_results = 1
    while params["startIndex"] < total_results:
        data = _request(params)
        total_results = int(data.get("totalResults", 0))
        for entry in data.get("vulnerabilities", []):
            item = _item_from_cve(entry.get("cve", {}), apply_min_cvss=apply_min_cvss)
            if item is not None:
                items.append(item)
        params["startIndex"] += PAGE_SIZE
        if params["startIndex"] < total_results:
            time.sleep(0.7 if config.NVD_API_KEY else 6)
    return items


def fetch_modified(start: datetime, end: datetime) -> list[Item]:
    """Fetch CVEs modified during a bounded UTC date window."""
    return _fetch_window(start, end, "mod")


def fetch_published_window(start: datetime, end: datetime) -> list[Item]:
    """Fetch CVEs published during a bounded UTC date window."""
    return _fetch_window(start, end, "pub")


def fetch_recent(hours: int | None = None) -> list[Item]:
    lookback = hours or config.NVD_LOOKBACK_HOURS
    end = datetime.now(timezone.utc)
    start = end - min(timedelta(hours=lookback), MAX_WINDOW)
    return fetch_modified(start, end)


def search(query: str, limit: int = 5) -> list[Item]:
    """Search NVD by a CVE ID or keyword without applying the feed CVSS filter."""
    query = query.strip()
    if not query:
        return []
    result_limit = min(max(limit, 1), 20)
    params: dict[str, Any] = {
        "resultsPerPage": result_limit,
        "startIndex": 0,
    }
    if re.fullmatch(r"CVE-\d{4}-\d+", query, re.IGNORECASE):
        params["cveId"] = query.upper()
    else:
        params["keywordSearch"] = query[:200]
    data = _request(params)
    return [
        item
        for entry in data.get("vulnerabilities", [])
        if (item := _item_from_cve(entry.get("cve", {}), apply_min_cvss=False)) is not None
    ][:result_limit]

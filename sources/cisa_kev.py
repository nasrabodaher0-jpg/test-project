"""CISA Known Exploited Vulnerabilities catalog adapter."""
import random
import time
from typing import Any

import requests

from items import AffectedProduct, Item

CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
CATALOG_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
MAX_RETRIES = 5


def fetch_recent(hours: int | None = None) -> list[Item]:
    del hours
    for attempt in range(MAX_RETRIES):
        try:
            response = requests.get(CATALOG_URL, timeout=30)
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
        data: dict[str, Any] = response.json()
        break
    else:
        raise RuntimeError("CISA KEV request retry limit exceeded")

    items = []
    for entry in data.get("vulnerabilities", []):
        cve_id = entry.get("cveID")
        if not cve_id:
            continue
        date_added = str(entry.get("dateAdded") or "")
        vendor = str(entry.get("vendorProject") or "")
        product = str(entry.get("product") or "")
        action = str(entry.get("requiredAction") or "")
        description = str(entry.get("shortDescription") or "")
        items.append(Item(
            id=f"cisa_kev:{cve_id}",
            source="CISA KEV",
            title=f"{cve_id} — CISA Known Exploited Vulnerability",
            url=CATALOG_PAGE,
            published_at=date_added,
            description=description,
            extra=f"{vendor} {product}".strip(),
            cve_id=str(cve_id).upper(),
            references=[CATALOG_PAGE],
            tags=["CISA KEV"],
            affected_products=[AffectedProduct(vendor=vendor, product=product)],
            source_metadata={
                "date_added": date_added or None,
                "vendor_project": vendor or None,
                "product": product or None,
                "required_action": action or None,
                "due_date": entry.get("dueDate"),
                "known_ransomware_campaign_use": entry.get(
                    "knownRansomwareCampaignUse"
                ),
            },
        ))
    return items

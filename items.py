"""Normalized record shapes shared by every intelligence source adapter."""
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Metric:
    metric_version: str
    score: float
    metric_source: str
    severity: str = ""
    vector: str = ""


@dataclass
class AffectedProduct:
    vendor: str = ""
    product: str = ""
    version_start: str = ""
    version_end: str = ""
    cpe_name: str = ""
    is_vulnerable: bool | None = None


@dataclass
class Item:
    id: str              # stable dedupe key, e.g. "cve:CVE-2026-12345"
    source: str           # Human-readable source identifier, normalized in db.py
    title: str
    url: str
    published_at: str     # ISO-8601 string, already in UTC
    severity: str = ""    # "critical"/"high"/"medium"/"low" when known
    cvss: float | None = None
    extra: str = ""         # short extra line (vendor/product, program name, bounty, etc.)
    description: str = ""   # the "how/why" — full CVE description, H1 public summary, template info.description
    technique: str = ""     # the "what was used" — attack vector / matcher-request pattern / weakness name
    tags: list[str] = field(default_factory=list)
    cve_id: str | None = None
    source_updated_at: str = ""
    vulnerability_status: str = "unknown"
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    affected_products: list[AffectedProduct] = field(default_factory=list)
    metrics: list[Metric] = field(default_factory=list)
    source_metadata: dict[str, Any] = field(default_factory=dict)

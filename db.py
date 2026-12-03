"""PostgreSQL models and transactional persistence for vulnerability records.

Schema changes are managed by Alembic. This module intentionally does not call
Base.metadata.create_all().
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import math
import os
import re
import threading
from typing import Any, Iterator
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
     REAL,
    String,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    create_engine,
    func,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, insert as pg_insert
from sqlalchemy.engine import Engine, URL, make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import NullPool

from classifier import classify
from items import Item, Metric


SOURCES = frozenset({"nvd", "nuclei", "hackerone", "cisa_kev", "epss"})
CHECKPOINT_KEYS = frozenset(
    {"nvd_pub", "nvd_mod", "nuclei", "hackerone", "cisa_kev", "epss"}
)
RECORD_KINDS = frozenset({"cve", "nuclei_template", "public_disclosure"})
SEVERITIES = frozenset({"critical", "high", "medium", "low", "info", "unknown"})
VULNERABILITY_STATUSES = frozenset(
    {"published", "rejected", "awaiting_analysis", "unknown"}
)
INGESTION_STATUSES = frozenset({"running", "success", "partial", "failed"})


class Base(DeclarativeBase):
    pass


vulnerability_technologies = Table(
    "vulnerability_technologies",
    Base.metadata,
    Column(
        "vulnerability_id",
        Uuid(as_uuid=True),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "technology_id",
        Uuid(as_uuid=True),
        ForeignKey("technologies.id", ondelete="CASCADE"),
        primary_key=True,
    ),
)

vulnerability_tags = Table(
    "vulnerability_tags",
    Base.metadata,
    Column(
        "vulnerability_id",
        Uuid(as_uuid=True),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "tag_id",
        Uuid(as_uuid=True),
        ForeignKey("tags.id", ondelete="CASCADE"),
        primary_key=True,
    ),
)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("source", "source_id", name="uq_vulnerabilities_source_id"),
        CheckConstraint("source IN ('nvd', 'nuclei', 'hackerone', 'cisa_kev', 'epss')"),
        CheckConstraint(
            "record_kind IN ('cve', 'nuclei_template', 'public_disclosure')"
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')"
        ),
        CheckConstraint(
            "vulnerability_status IN "
            "('published', 'rejected', 'awaiting_analysis', 'unknown')"
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    source: Mapped[str] = mapped_column(String(30), nullable=False)
    source_id: Mapped[str] = mapped_column(Text, nullable=False)
    record_kind: Mapped[str] = mapped_column(String(30), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(30))
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    technique: Mapped[str | None] = mapped_column(Text)
    source_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    vulnerability_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="unknown"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Technology(Base):
    __tablename__ = "technologies"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)


class Tag(Base):
    __tablename__ = "tags"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)


class AffectedProduct(Base):
    __tablename__ = "affected_products"
    __table_args__ = (
        UniqueConstraint(
            "vulnerability_id",
            "vendor",
            "product",
            "version_start",
            "version_end",
            "cpe_name",
            name="uq_affected_products_identity",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    vulnerability_id: Mapped[UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    vendor: Mapped[str | None] = mapped_column(Text)
    product: Mapped[str | None] = mapped_column(Text)
    version_start: Mapped[str | None] = mapped_column(Text)
    version_end: Mapped[str | None] = mapped_column(Text)
    cpe_name: Mapped[str | None] = mapped_column(Text)
    is_vulnerable: Mapped[bool | None] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class VulnerabilityReference(Base):
    __tablename__ = "vulnerability_references"
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "url", name="uq_vulnerability_reference_url"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    vulnerability_id: Mapped[UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    reference_type: Mapped[str | None] = mapped_column(String(50))
    source_name: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class VulnerabilityMetric(Base):
    __tablename__ = "vulnerability_metrics"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    vulnerability_id: Mapped[UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    metric_version: Mapped[str | None] = mapped_column(String(30))
    score: Mapped[float | None] = mapped_column(Real)
    severity: Mapped[str | None] = mapped_column(String(20))
    vector: Mapped[str | None] = mapped_column(Text)
    metric_source: Mapped[str | None] = mapped_column(String(30))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class VulnerabilityHistory(Base):
    __tablename__ = "vulnerability_history"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    vulnerability_id: Mapped[UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    field_name: Mapped[str] = mapped_column(String(100), nullable=False)
    old_value: Mapped[Any | None] = mapped_column(JSONB)
    new_value: Mapped[Any | None] = mapped_column(JSONB)
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    change_source: Mapped[str | None] = mapped_column(String(30))


class IngestCheckpoint(Base):
    __tablename__ = "ingest_checkpoints"

    source: Mapped[str] = mapped_column(String(30), primary_key=True)
    cursor_value: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IngestionRun(Base):
    __tablename__ = "ingestion_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('running', 'success', 'partial', 'failed')",
            name="ck_ingestion_runs_status",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    source: Mapped[str | None] = mapped_column(String(30))
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="running")
    fetched_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    inserted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_summary: Mapped[str | None] = mapped_column(Text)
    duration_ms: Mapped[int | None] = mapped_column(Integer)


class PlatformStat(Base):
    __tablename__ = "platform_stats"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


Index("ix_vulnerabilities_published_at_desc", Vulnerability.published_at.desc())
Index("ix_vulnerabilities_severity", Vulnerability.severity)
Index("ix_vulnerabilities_source", Vulnerability.source)
Index("ix_vulnerabilities_cve_id", Vulnerability.cve_id)
Index("ix_vulnerabilities_record_kind", Vulnerability.record_kind)
Index("ix_vulnerability_technologies_technology_id", vulnerability_technologies.c.technology_id)
Index("ix_vulnerability_tags_tag_id", vulnerability_tags.c.tag_id)
Index("ix_affected_products_product", AffectedProduct.product)
Index("ix_affected_products_vendor", AffectedProduct.vendor)
Index("ix_ingestion_runs_source_started", IngestionRun.source, IngestionRun.started_at.desc())


_TECHNOLOGY_PATTERNS = [
    (r"\bApache\s+(?:HTTP\s+)?Server\b", "Apache HTTP Server"),
    (r"\bApache\s+Struts\b", "Apache Struts"),
    (r"\bApache\s+Kafka\b", "Apache Kafka"),
    (r"(?<![A-Za-z0-9])C\+\+(?![A-Za-z0-9])", "C++"),
    (r"(?<![A-Za-z0-9])C#(?![A-Za-z0-9])", "C#"),
    (r"(?<![A-Za-z0-9])(?:\.NET|dotnet)(?![A-Za-z0-9])", ".NET"),
    (r"\bRuby\s+on\s+Rails\b", "Ruby on Rails"),
    (r"\bRails\b", "Ruby on Rails"),
    (r"\b(?:Node\.?js)\b", "Node.js"),
    (r"\b(?:WordPress|WP)\b", "WordPress"),
    (r"\b(?:Kubernetes|k8s)\b", "Kubernetes"),
    (r"\b(?:PostgreSQL|Postgres)\b", "PostgreSQL"),
    (r"\bApache\b(?!\s+(?:Kafka|Struts|HTTP\s+Server)\b)", "Apache HTTP Server"),
    (r"\bElasticsearch\b", "Elasticsearch"),
    (r"\b(?:MySQL)\b", "MySQL"),
    (r"\b(?:Laravel|Django|Nginx|Docker|Jenkins|GitLab|Joomla|Drupal|Magento)\b", None),
    (r"\b(?:React|Vue(?:\.js)?|Angular|PHP|Java|Spring|Tomcat|Redis|MongoDB)\b", None),
    (
        r"\b(?:C\s+(?:language|programming language)|"
        r"(?:written|implemented|developed)\s+in\s+C)\b|(?<!\w)C/C\+\+(?!\w)",
        "C",
    ),
]
_TECHNOLOGY_PATTERNS.sort(key=lambda pair: len(pair[0]), reverse=True)
_COMPILED_TECHNOLOGY_PATTERNS = [
    (re.compile(pattern, re.IGNORECASE), canonical)
    for pattern, canonical in _TECHNOLOGY_PATTERNS
]
_CANONICAL_NAMES = {
    name.casefold(): name
    for name in (
        "Laravel", "Django", "Nginx", "Docker", "Kubernetes", "MySQL",
        "PostgreSQL", "Jenkins", "GitLab", "Joomla", "Drupal", "Magento",
        "React", "Vue", "Angular", "PHP", "Java", "Ruby on Rails", "Spring",
        "Tomcat", "Redis", "MongoDB", "Elasticsearch",
    )
}
_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)
_CVSS_VECTOR_PATTERN = re.compile(r"\bCVSS vector:\s*(\S+)", re.IGNORECASE)
_CVSS_VERSION_PATTERN = re.compile(r"^CVSS:(\d+(?:\.\d+)?)/", re.IGNORECASE)
_CWE_PATTERN = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(api[_-]?key|api[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|private[_-]?key|token|password|secret|cookie)\b"
    r"(\s*[:=]\s*)\S+"
)
_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+\S+")
_AUTHORIZATION_PATTERN = re.compile(
    r"(?i)\b(authorization)\b(\s*[:=]\s*)(?:\S+\s+\S+|\S+)"
)
_DATABASE_URL_PATTERN = re.compile(
    r"(?i)\bpostgres(?:ql)?(?:\+\w+)?://\S+"
)


def extract_technologies(text: str) -> list[str]:
    """Return canonical technology names found as whole-name matches."""
    if not text:
        return []
    found: set[str] = set()
    for pattern, canonical in _COMPILED_TECHNOLOGY_PATTERNS:
        for match in pattern.finditer(text):
            name = canonical or _CANONICAL_NAMES.get(match.group(0).casefold())
            if name:
                found.add(name)
    return sorted(found, key=str.casefold)


@dataclass(frozen=True)
class UpsertResult:
    fetched: int = 0
    inserted: int = 0
    updated: int = 0
    skipped: int = 0
    failed: int = 0


_ENGINE_LOCK = threading.Lock()
_ENGINES: dict[str, Engine] = {}
_SESSION_FACTORIES: dict[str, sessionmaker[Session]] = {}


def _normalized_database_url(env_name: str) -> URL:
    raw_url = os.environ.get(env_name, "").strip()
    if not raw_url:
        raise RuntimeError(f"{env_name} is required")
    if raw_url.startswith("postgres://"):
        raw_url = "postgresql://" + raw_url[len("postgres://"):]
    url = make_url(raw_url)
    if url.drivername in {"postgresql", "postgresql+psycopg2"}:
        url = url.set(drivername="postgresql+psycopg")
    if url.drivername != "postgresql+psycopg":
        raise ValueError(f"{env_name} must use PostgreSQL with Psycopg 3")
    return url


def _get_engine(role: str, env_name: str, worker: bool) -> Engine:
    with _ENGINE_LOCK:
        engine = _ENGINES.get(role)
        if engine is not None:
            return engine
        url = _normalized_database_url(env_name)
        options: dict[str, Any] = {
            "connect_args": {"prepare_threshold": None},
            "pool_pre_ping": True,
        }
        if worker:
            options["poolclass"] = NullPool
        else:
            options["pool_size"] = 5
            options["max_overflow"] = 5
        engine = create_engine(url, **options)
        _ENGINES[role] = engine
        return engine


def get_worker_engine() -> Engine:
    """Return the short-lived ingestion engine using DATABASE_URL."""
    return _get_engine("worker", "DATABASE_URL", worker=True)


def get_read_engine() -> Engine:
    """Return the bounded API engine using the read-only DATABASE_URL_RO role."""
    return _get_engine("read", "DATABASE_URL_RO", worker=False)


def get_migration_engine() -> Engine:
    """Return a direct migration engine using DATABASE_URL_MIGRATION."""
    return _get_engine("migration", "DATABASE_URL_MIGRATION", worker=True)


def dispose_engines() -> None:
    """Dispose process engines during application shutdown."""
    with _ENGINE_LOCK:
        for engine in _ENGINES.values():
            engine.dispose()
        _ENGINES.clear()
        _SESSION_FACTORIES.clear()


@contextmanager
def session_scope(engine: Engine | None = None) -> Iterator[Session]:
    selected_engine = engine if engine is not None else get_worker_engine()
    key = str(id(selected_engine))
    with _ENGINE_LOCK:
        factory = _SESSION_FACTORIES.get(key)
        if factory is None:
            factory = sessionmaker(bind=selected_engine, expire_on_commit=False)
            _SESSION_FACTORIES[key] = factory
    with factory() as session:
        with session.begin():
            yield session


def check_database_connection(engine: Engine | None = None) -> None:
    """Raise the underlying connection error unless SELECT 1 succeeds."""
    selected_engine = engine if engine is not None else get_worker_engine()
    with selected_engine.connect() as connection:
        connection.execute(text("SELECT 1"))


def _normalize_source(source: str) -> str:
    candidate = source.strip().casefold()
    if candidate == "nuclei" or candidate.startswith("nuclei/"):
        return "nuclei"
    aliases = {
        "nvd": "nvd",
        "hackerone": "hackerone",
        "h1": "hackerone",
        "cisa_kev": "cisa_kev",
        "cisa kev": "cisa_kev",
        "epss": "epss",
    }
    normalized = aliases.get(candidate)
    if normalized not in SOURCES:
        raise ValueError(f"Unsupported source: {source!r}")
    return normalized


def _record_kind(source: str) -> str:
    if source == "nuclei":
        return "nuclei_template"
    if source == "hackerone":
        return "public_disclosure"
    return "cve"


def _source_id(item: Item, source: str) -> str:
    prefixes = {
        "nvd": ("cve:",),
        "nuclei": ("nuclei:",),
        "hackerone": ("h1:", "hackerone:"),
        "cisa_kev": ("cisa_kev:",),
        "epss": ("epss:",),
    }
    source_id = item.id
    for prefix in prefixes[source]:
        if source_id.casefold().startswith(prefix):
            source_id = source_id[len(prefix):]
            break
    source_id = source_id.strip()
    if not source_id:
        raise ValueError(f"Item from {source} has an empty source ID")
    return source_id


def _cve_id(item: Item) -> str | None:
    if item.cve_id:
        match = _CVE_PATTERN.fullmatch(item.cve_id.strip())
        if match:
            return match.group(0).upper()
    text_to_search = " ".join(
        part for part in (
            item.id,
            item.title,
            item.extra or "",
            item.technique or "",
        )
    )
    match = _CVE_PATTERN.search(text_to_search)
    return match.group(0).upper() if match else None


def _parse_datetime(value: str | datetime | None) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        normalized = value.strip()
        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 datetime: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _severity(value: str | None) -> str:
    normalized = (value or "").strip().casefold()
    if normalized == "moderate":
        normalized = "medium"
    if normalized in {"none", "informational"}:
        normalized = "info"
    return normalized if normalized in SEVERITIES else "unknown"


def _json_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _safe_error_summary(value: str | None) -> str | None:
    if not value:
        return None
    summary = _BEARER_PATTERN.sub("Bearer [REDACTED]", value)
    summary = _AUTHORIZATION_PATTERN.sub(r"\1\2[REDACTED]", summary)
    summary = _SECRET_ASSIGNMENT_PATTERN.sub(r"\1\2[REDACTED]", summary)
    summary = _DATABASE_URL_PATTERN.sub("[DATABASE_URL REDACTED]", summary)
    return summary[:2000]


def _upsert_named_entity(session: Session, model: type[Technology] | type[Tag], name: str) -> UUID:
    statement = (
        pg_insert(model)
        .values(name=name)
        .on_conflict_do_nothing(index_elements=[model.name])
    )
    session.execute(statement)
    entity_id = session.scalar(select(model.id).where(model.name == name))
    if entity_id is None:
        raise RuntimeError(f"Failed to persist normalized name {name!r}")
    return entity_id


def _add_association(
    session: Session,
    association: Table,
    vulnerability_id: UUID,
    entity_id: UUID,
) -> bool:
    entity_column = (
        "technology_id"
        if association.name == vulnerability_technologies.name
        else "tag_id"
    )
    values = {"vulnerability_id": vulnerability_id, entity_column: entity_id}
    result = session.execute(pg_insert(association).values(**values).on_conflict_do_nothing())
    return bool(result.rowcount)


def _valid_reference_url(value: str) -> str | None:
    url = (value or "").strip().rstrip(".,);]")
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
    except ValueError:
        return None
    if (
        parsed.scheme.casefold() not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    return url


def _add_references(session: Session, vulnerability_id: UUID, item: Item, source: str) -> bool:
    candidates = [
        item.url,
        *(item.references or []),
        *_URL_PATTERN.findall(item.technique or ""),
    ]
    changed = False
    for candidate in candidates:
        url = _valid_reference_url(candidate)
        if not url:
            continue
        statement = (
            pg_insert(VulnerabilityReference)
            .values(
                vulnerability_id=vulnerability_id,
                url=url,
                reference_type="source_record" if candidate == item.url else "reference",
                source_name=source,
            )
            .on_conflict_do_nothing(
                index_elements=[
                    VulnerabilityReference.vulnerability_id,
                    VulnerabilityReference.url,
                ]
            )
        )
        changed = bool(session.execute(statement).rowcount) or changed
    return changed


def _add_metric(
    session: Session,
    vulnerability_id: UUID,
    metric: Metric,
    source: str,
) -> bool:
    score = float(metric.score)
    metric_source = metric.metric_source.strip().casefold() or source
    maximum = 1 if metric_source == "epss" else 10
    if not math.isfinite(score) or not 0 <= score <= maximum:
        raise ValueError(f"Invalid {metric_source} score: {metric.score!r}")

    version = metric.metric_version.strip() or "unknown"
    vector = metric.vector.strip() or None
    filters = [
        VulnerabilityMetric.vulnerability_id == vulnerability_id,
        VulnerabilityMetric.metric_version == version,
        VulnerabilityMetric.metric_source == metric_source,
        VulnerabilityMetric.score == score,
        VulnerabilityMetric.vector.is_(None)
        if vector is None
        else VulnerabilityMetric.vector == vector,
    ]
    if session.scalar(select(VulnerabilityMetric.id).where(*filters)) is not None:
        return False

    session.add(VulnerabilityMetric(
        vulnerability_id=vulnerability_id,
        metric_version=version,
        score=score,
        severity=_severity(metric.severity) if metric.severity else None,
        vector=vector,
        metric_source=metric_source,
    ))
    return True


def _add_metrics(session: Session, vulnerability_id: UUID, item: Item, source: str) -> bool:
    metrics = list(item.metrics)
    has_primary_cvss = item.cvss is not None and any(
        float(metric.score) == float(item.cvss)
        and (
            metric.metric_source.casefold() == source
            or source == "nvd" and metric.metric_version in {"4.0", "3.1", "3.0", "2.0"}
        )
        for metric in metrics
    )
    if item.cvss is not None and not has_primary_cvss:
        vector_match = _CVSS_VECTOR_PATTERN.search(item.technique or "")
        vector = vector_match.group(1) if vector_match else ""
        version_match = _CVSS_VERSION_PATTERN.match(vector)
        metrics.append(Metric(
            metric_version=version_match.group(1) if version_match else "unknown",
            score=float(item.cvss),
            metric_source=source,
            severity=item.severity,
            vector=vector,
        ))
    changed = False
    for metric in metrics:
        changed = _add_metric(session, vulnerability_id, metric, source) or changed
    return changed


def _add_affected_products(
    session: Session,
    vulnerability_id: UUID,
    item: Item,
) -> bool:
    changed = False
    for product in item.affected_products:
        fields = {
            "vendor": product.vendor.strip() or None,
            "product": product.product.strip() or None,
            "version_start": product.version_start.strip() or None,
            "version_end": product.version_end.strip() or None,
            "cpe_name": product.cpe_name.strip() or None,
            "is_vulnerable": product.is_vulnerable,
        }
        filters = [AffectedProduct.vulnerability_id == vulnerability_id]
        for field, value in fields.items():
            column = getattr(AffectedProduct, field)
            filters.append(column.is_(None) if value is None else column == value)
        exists = session.scalar(select(AffectedProduct.id).where(*filters))
        if exists is None:
            session.add(AffectedProduct(vulnerability_id=vulnerability_id, **fields))
            changed = True
    return changed


def _store_relationships(session: Session, vulnerability_id: UUID, item: Item, source: str) -> bool:
    content = " ".join(
        part for part in (
            item.title,
            item.description or "",
            item.extra or "",
            item.technique or "",
        ) if part
    )
    technologies = extract_technologies(content)
    tags = set(item.tags or [])
    tags.update(classify(content))
    tags.update(value.strip()[:100] for value in item.cwe if value.strip())
    tags.update(match.group(0).upper() for match in _CWE_PATTERN.finditer(item.technique or ""))

    changed = False
    for name in technologies:
        technology_id = _upsert_named_entity(session, Technology, name)
        changed = _add_association(
            session, vulnerability_technologies, vulnerability_id, technology_id
        ) or changed
    for tag in sorted({value.strip()[:100] for value in tags if value.strip()}):
        tag_id = _upsert_named_entity(session, Tag, tag)
        changed = _add_association(session, vulnerability_tags, vulnerability_id, tag_id) or changed

    changed = _add_references(session, vulnerability_id, item, source) or changed
    changed = _add_metrics(session, vulnerability_id, item, source) or changed
    changed = _add_affected_products(session, vulnerability_id, item) or changed
    return changed


def _upsert_item(session: Session, item: Item, source: str) -> tuple[str, bool]:
    item_source = _normalize_source(item.source)
    if item_source != source:
        raise ValueError(
            f"Item {item.id!r} belongs to {item_source}, not the requested source {source}"
        )
    if not (item.title or "").strip():
        raise ValueError(f"Item from {source} has an empty title")

    source_id = _source_id(item, source)
    now = datetime.now(timezone.utc)
    published_at = _parse_datetime(item.published_at)
    source_updated_at = _parse_datetime(item.source_updated_at)
    values = {
        "source": source,
        "source_id": source_id,
        "record_kind": _record_kind(source),
        "cve_id": _cve_id(item),
        "title": item.title.strip(),
        "description": (item.description or "").strip() or None,
        "technique": (item.technique or "").strip() or None,
        "source_metadata": item.source_metadata or {},
        "severity": _severity(item.severity),
        "published_at": published_at,
        "source_updated_at": source_updated_at,
        "vulnerability_status": item.vulnerability_status or "unknown",
        "first_seen_at": now,
        "last_seen_at": now,
    }
    statement = (
        pg_insert(Vulnerability)
        .values(**values)
        .on_conflict_do_nothing(constraint="uq_vulnerabilities_source_id")
        .returning(Vulnerability.id)
    )
    vulnerability_id = session.scalar(statement)
    is_new = vulnerability_id is not None
    changed = is_new
    updates: dict[str, Any] = {}

    if is_new:
        vulnerability_id = UUID(str(vulnerability_id))
    else:
        existing = session.scalar(
            select(Vulnerability)
            .where(
                Vulnerability.source == source,
                Vulnerability.source_id == source_id,
            )
            .with_for_update()
        )
        if existing is None:
            raise RuntimeError(f"Conflicting record disappeared: {source}/{source_id}")
        vulnerability_id = existing.id
        for field in (
            "cve_id",
            "title",
            "description",
            "technique",
            "source_metadata",
            "severity",
            "published_at",
            "source_updated_at",
            "vulnerability_status",
        ):
            new_value = values[field]
            old_value = getattr(existing, field)
            if new_value is None or new_value == "":
                continue
            if field == "source_metadata" and not new_value and old_value:
                continue
            if field == "severity" and new_value == "unknown" and old_value != "unknown":
                continue
            if field == "vulnerability_status" and new_value == "unknown" and old_value != "unknown":
                continue
            if old_value != new_value:
                updates[field] = new_value
                session.add(VulnerabilityHistory(
                    vulnerability_id=existing.id,
                    field_name=field,
                    old_value=_json_value(old_value),
                    new_value=_json_value(new_value),
                    change_source=source,
                ))
        existing.last_seen_at = now
        if updates:
            for field, value in updates.items():
                setattr(existing, field, value)
            existing.updated_at = now
            changed = True

    relationships_changed = _store_relationships(session, vulnerability_id, item, source)
    if not is_new and relationships_changed and not updates:
        existing.updated_at = now
    changed = relationships_changed or changed
    return ("inserted" if is_new else "updated" if changed else "skipped"), changed


def upsert_items(items: list[Item], source: str) -> UpsertResult:
    """Atomically insert or update a source batch and its related records."""
    normalized_source = _normalize_source(source)
    inserted = updated = skipped = 0
    with session_scope() as session:
        for item in items:
            outcome, _ = _upsert_item(session, item, normalized_source)
            if outcome == "inserted":
                inserted += 1
            elif outcome == "updated":
                updated += 1
            else:
                skipped += 1
    return UpsertResult(
        fetched=len(items),
        inserted=inserted,
        updated=updated,
        skipped=skipped,
    )


def get_checkpoint(source: str) -> str | None:
    normalized_source = _normalize_checkpoint(source)
    with session_scope() as session:
        return session.scalar(
            select(IngestCheckpoint.cursor_value)
            .where(IngestCheckpoint.source == normalized_source)
        )


def get_recent_cve_ids(limit: int = 1000) -> list[str]:
    if limit < 1:
        raise ValueError("limit must be positive")
    with session_scope() as session:
        rows = session.scalars(
            select(Vulnerability.cve_id)
            .where(Vulnerability.cve_id.is_not(None))
            .order_by(
                Vulnerability.source_updated_at.desc().nullslast(),
                Vulnerability.last_seen_at.desc(),
            )
            .limit(limit * 3)
        )
        return list(dict.fromkeys(rows))[:limit]


def set_checkpoint(source: str, cursor_value: str) -> None:
    """Persist a cursor after its associated ingestion transaction succeeds."""
    normalized_source = _normalize_checkpoint(source)
    value = cursor_value.strip()
    if not value:
        raise ValueError("Checkpoint cursor_value cannot be empty")
    statement = (
        pg_insert(IngestCheckpoint)
        .values(source=normalized_source, cursor_value=value, updated_at=func.now())
        .on_conflict_do_update(
            index_elements=[IngestCheckpoint.source],
            set_={"cursor_value": value, "updated_at": func.now()},
        )
    )
    with session_scope() as session:
        session.execute(statement)


def _normalize_checkpoint(source: str) -> str:
    normalized = source.strip().casefold()
    if normalized not in CHECKPOINT_KEYS:
        raise ValueError(f"Unsupported checkpoint key: {source!r}")
    return normalized


def start_ingestion_run(source: str | None = None) -> UUID:
    normalized_source = _normalize_source(source) if source else None
    with session_scope() as session:
        run = IngestionRun(source=normalized_source, status="running")
        session.add(run)
        session.flush()
        return run.id


def finish_ingestion_run(
    run_id: UUID,
    result: UpsertResult,
    status: str,
    error_summary: str | None = None,
) -> None:
    if status not in INGESTION_STATUSES - {"running"}:
        raise ValueError(f"Invalid completed ingestion status: {status!r}")
    with session_scope() as session:
        run = session.scalar(
            select(IngestionRun).where(IngestionRun.id == run_id).with_for_update()
        )
        if run is None:
            raise LookupError(f"Ingestion run not found: {run_id}")
        if run.status != "running":
            raise ValueError(f"Ingestion run {run_id} has already been completed")
        run.finished_at = datetime.now(timezone.utc)
        run.duration_ms = max(
            0, int((run.finished_at - run.started_at).total_seconds() * 1000)
        )
        run.status = status
        run.fetched_count = result.fetched
        run.inserted_count = result.inserted
        run.updated_count = result.updated
        run.skipped_count = result.skipped
        run.failed_count = result.failed
        run.error_summary = _safe_error_summary(error_summary)

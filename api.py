"""Read-only REST API for the vulnerability archive."""
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import logging
from typing import Annotated, Any
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import JSONResponse
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

import config
import db
from db import (
    AffectedProduct,
    IngestionRun,
    Tag,
    Technology,
    Vulnerability,
    VulnerabilityHistory,
    VulnerabilityMetric,
    VulnerabilityReference,
    vulnerability_tags,
    vulnerability_technologies,
)

logger = logging.getLogger("vuln_platform.api")
limiter = Limiter(key_func=get_remote_address)


class SearchItem(BaseModel):
    id: UUID
    source: str
    source_id: str
    record_kind: str
    cve_id: str | None
    title: str
    description: str | None
    severity: str
    published_at: datetime | None
    cvss_score: float | None = None
    technologies: list[str] = Field(default_factory=list)


class SearchResponse(BaseModel):
    results: list[SearchItem]
    total: int
    page: int
    page_size: int


class ORMResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class MetricResponse(ORMResponse):
    metric_version: str | None
    score: float | None
    severity: str | None
    vector: str | None
    metric_source: str | None
    created_at: datetime


class ReferenceResponse(ORMResponse):
    url: str
    reference_type: str | None
    source_name: str | None


class ProductResponse(ORMResponse):
    vendor: str | None
    product: str | None
    version_start: str | None
    version_end: str | None
    cpe_name: str | None
    is_vulnerable: bool | None


class HistoryResponse(ORMResponse):
    field_name: str
    old_value: Any
    new_value: Any
    changed_at: datetime
    change_source: str | None


class VulnerabilityDetail(SearchItem):
    technique: str | None
    source_updated_at: datetime | None
    vulnerability_status: str
    source_metadata: dict[str, Any]
    metrics: list[MetricResponse]
    references: list[ReferenceResponse]
    affected_products: list[ProductResponse]
    tags: list[str]
    history: list[HistoryResponse]


class TechnologySummary(BaseModel):
    name: str
    vulnerability_count: int


class SourceStatus(BaseModel):
    source: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    duration_ms: int | None
    fetched_count: int
    inserted_count: int
    updated_count: int
    failed_count: int
    error_summary: str | None


class StatsResponse(BaseModel):
    total_records: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    unknown: int
    new_this_week: int
    cve_records: int
    nuclei_templates: int
    public_disclosures: int
    kev_records: int


def _session():
    with db.session_scope(db.get_read_engine()) as session:
        yield session


SessionDependency = Annotated[Session, Depends(_session)]


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _cvss_order():
    return case(
        (VulnerabilityMetric.metric_version == "4.0", 0),
        (VulnerabilityMetric.metric_version == "3.1", 1),
        (VulnerabilityMetric.metric_version == "3.0", 2),
        (VulnerabilityMetric.metric_version == "2.0", 3),
        (VulnerabilityMetric.metric_source == "nuclei", 4),
        else_=5,
    )


def _latest_cvss(session: Session, ids: list[UUID]) -> dict[UUID, float]:
    if not ids:
        return {}
    rows = session.execute(
        select(VulnerabilityMetric.vulnerability_id, VulnerabilityMetric.score)
        .where(
            VulnerabilityMetric.vulnerability_id.in_(ids),
            or_(
                VulnerabilityMetric.metric_version.in_(("4.0", "3.1", "3.0", "2.0")),
                VulnerabilityMetric.metric_source == "nuclei",
            ),
            VulnerabilityMetric.metric_source != "epss",
        )
        .order_by(
            _cvss_order(),
            VulnerabilityMetric.created_at.desc(),
            VulnerabilityMetric.id.desc(),
        )
    )
    result: dict[UUID, float] = {}
    for vulnerability_id, score in rows:
        if vulnerability_id not in result and score is not None:
            result[vulnerability_id] = float(score)
    return result


def _technologies_for(session: Session, ids: list[UUID]) -> dict[UUID, list[str]]:
    if not ids:
        return {}
    rows = session.execute(
        select(vulnerability_technologies.c.vulnerability_id, Technology.name)
        .join(
            Technology,
            Technology.id == vulnerability_technologies.c.technology_id,
        )
        .where(vulnerability_technologies.c.vulnerability_id.in_(ids))
        .order_by(Technology.name)
    )
    result: dict[UUID, list[str]] = {}
    for vulnerability_id, name in rows:
        result.setdefault(vulnerability_id, []).append(name)
    return result


def _search_item(
    vulnerability: Vulnerability,
    cvss_score: float | None,
    technologies: list[str],
) -> SearchItem:
    return SearchItem(
        id=vulnerability.id,
        source=vulnerability.source,
        source_id=vulnerability.source_id,
        record_kind=vulnerability.record_kind,
        cve_id=vulnerability.cve_id,
        title=vulnerability.title,
        description=vulnerability.description,
        severity=vulnerability.severity,
        published_at=vulnerability.published_at,
        cvss_score=cvss_score,
        technologies=technologies,
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    db.dispose_engines()


app = FastAPI(
    title="Vuln Intelligence Platform API",
    version="1.0.0",
    description="Read-only archive of publicly disclosed vulnerability intelligence.",
    lifespan=lifespan,
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(config.ALLOWED_ORIGINS),
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["Accept", "Content-Type"],
)


@app.exception_handler(Exception)
async def internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error(
        "API request failed: %s %s (%s)",
        request.method,
        request.url.path,
        type(exc).__name__,
    )
    return JSONResponse(status_code=500, content={"detail": "internal server error"})


@app.get("/healthz")
@limiter.limit(config.API_RATE_LIMIT)
def healthz(request: Request) -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
@limiter.limit(config.API_RATE_LIMIT)
def readyz(request: Request) -> dict[str, str]:
    try:
        db.check_database_connection(db.get_read_engine())
    except Exception as exc:
        logger.error("readiness check failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="database unavailable") from None
    return {"status": "ready"}


@app.get("/search", response_model=SearchResponse)
@limiter.limit(config.API_RATE_LIMIT)
def search(
    request: Request,
    session: SessionDependency,
    q: str | None = Query(None, max_length=200),
    cve_id: str | None = Query(None, max_length=30),
    technology: str | None = Query(None, max_length=80),
    source: str | None = Query(None, max_length=30),
    technique: str | None = Query(None, max_length=80),
    record_kind: str | None = Query(None, max_length=30),
    severity: str | None = Query(None, max_length=20),
    status: str | None = Query(None, max_length=30),
    since: datetime | None = None,
    until: datetime | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=50),
) -> SearchResponse:
    if since and since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    if until and until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    if since and until and since > until:
        raise HTTPException(status_code=422, detail="since must be before until")
    if source and source not in db.SOURCES:
        raise HTTPException(status_code=422, detail="unsupported source")
    if record_kind and record_kind not in db.RECORD_KINDS:
        raise HTTPException(status_code=422, detail="unsupported record_kind")
    if severity and severity not in db.SEVERITIES:
        raise HTTPException(status_code=422, detail="unsupported severity")
    if status and status not in db.VULNERABILITY_STATUSES:
        raise HTTPException(status_code=422, detail="unsupported status")

    statement = select(Vulnerability)
    if q and q.strip():
        pattern = f"%{_escape_like(q.strip())}%"
        statement = statement.where(
            Vulnerability.title.ilike(pattern, escape="\\")
            | Vulnerability.description.ilike(pattern, escape="\\")
            | Vulnerability.cve_id.ilike(pattern, escape="\\")
        )
    if cve_id:
        statement = statement.where(Vulnerability.cve_id == cve_id.strip().upper())
    if source:
        statement = statement.where(Vulnerability.source == source)
    if record_kind:
        statement = statement.where(Vulnerability.record_kind == record_kind)
    if severity:
        statement = statement.where(Vulnerability.severity == severity)
    if status:
        statement = statement.where(Vulnerability.vulnerability_status == status)
    if since:
        statement = statement.where(Vulnerability.published_at >= since)
    if until:
        statement = statement.where(Vulnerability.published_at <= until)
    if technique:
        pattern = f"%{_escape_like(technique.strip())}%"
        statement = statement.where(Vulnerability.technique.ilike(pattern, escape="\\"))
    if technology:
        statement = statement.where(
            Vulnerability.id.in_(
                select(vulnerability_technologies.c.vulnerability_id)
                .join(
                    Technology,
                    Technology.id == vulnerability_technologies.c.technology_id,
                )
                .where(
                    Technology.name.ilike(
                        _escape_like(technology.strip()), escape="\\"
                    )
                )
            )
        )

    total = int(session.scalar(select(func.count()).select_from(statement.subquery())) or 0)
    rows = session.execute(
        statement
        .order_by(
            Vulnerability.published_at.desc().nullslast(),
            Vulnerability.id.desc(),
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    vulnerabilities = [row[0] for row in rows]
    technology_map = _technologies_for(
        session, [row.id for row in vulnerabilities]
    )
    cvss_map = _latest_cvss(session, [row.id for row in vulnerabilities])
    result = []
    for vulnerability in vulnerabilities:
        result.append(_search_item(
            vulnerability,
            cvss_map.get(vulnerability.id),
            technology_map.get(vulnerability.id, []),
        ))
    return SearchResponse(results=result, total=total, page=page, page_size=page_size)


@app.get("/vulnerabilities/{vulnerability_id}", response_model=VulnerabilityDetail)
@limiter.limit(config.API_RATE_LIMIT)
def vulnerability_detail(
    request: Request,
    vulnerability_id: UUID,
    session: SessionDependency,
) -> VulnerabilityDetail:
    vulnerability = session.get(Vulnerability, vulnerability_id)
    if vulnerability is None:
        raise HTTPException(status_code=404, detail="vulnerability not found")
    metrics = session.scalars(
        select(VulnerabilityMetric)
        .where(VulnerabilityMetric.vulnerability_id == vulnerability_id)
        .order_by(_cvss_order())
        .order_by(VulnerabilityMetric.created_at.desc())
    ).all()
    references = session.scalars(
        select(VulnerabilityReference)
        .where(VulnerabilityReference.vulnerability_id == vulnerability_id)
        .order_by(VulnerabilityReference.url)
    ).all()
    products = session.scalars(
        select(AffectedProduct)
        .where(AffectedProduct.vulnerability_id == vulnerability_id)
        .order_by(AffectedProduct.vendor, AffectedProduct.product)
    ).all()
    tags = session.scalars(
        select(Tag.name)
        .join(vulnerability_tags, Tag.id == vulnerability_tags.c.tag_id)
        .where(vulnerability_tags.c.vulnerability_id == vulnerability_id)
        .order_by(Tag.name)
    ).all()
    history = session.scalars(
        select(VulnerabilityHistory)
        .where(VulnerabilityHistory.vulnerability_id == vulnerability_id)
        .order_by(VulnerabilityHistory.changed_at.desc())
    ).all()
    technologies = _technologies_for(session, [vulnerability_id]).get(vulnerability_id, [])
    cvss_rows = [
        metric
        for metric in metrics
        if vulnerability.source in {"nvd", "nuclei"}
        and (
            metric.metric_version in {"4.0", "3.1", "3.0", "2.0"}
            or metric.metric_source == "nuclei"
        )
    ]
    cvss_score = cvss_rows[0].score if cvss_rows else None
    base = _search_item(vulnerability, cvss_score, technologies)
    return VulnerabilityDetail(
        **base.model_dump(),
        technique=vulnerability.technique,
        source_updated_at=vulnerability.source_updated_at,
        vulnerability_status=vulnerability.vulnerability_status,
        source_metadata=vulnerability.source_metadata or {},
        metrics=[MetricResponse.model_validate(metric) for metric in metrics],
        references=[ReferenceResponse.model_validate(reference) for reference in references],
        affected_products=[ProductResponse.model_validate(product) for product in products],
        tags=list(tags),
        history=[HistoryResponse.model_validate(record) for record in history],
    )


@app.get("/technologies", response_model=list[TechnologySummary])
@limiter.limit(config.API_RATE_LIMIT)
def technologies(request: Request, session: SessionDependency) -> list[TechnologySummary]:
    rows = session.execute(
        select(Technology.name, func.count(vulnerability_technologies.c.vulnerability_id))
        .join(
            vulnerability_technologies,
            Technology.id == vulnerability_technologies.c.technology_id,
        )
        .group_by(Technology.name)
        .order_by(Technology.name)
    )
    return [
        TechnologySummary(name=name, vulnerability_count=count)
        for name, count in rows
    ]


@app.get("/technologies/{name}")
@limiter.limit(config.API_RATE_LIMIT)
def technology_detail(
    request: Request,
    name: str,
    session: SessionDependency,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=50),
) -> dict[str, Any]:
    technology = session.scalar(
        select(Technology).where(
            Technology.name.ilike(_escape_like(name), escape="\\")
        )
    )
    if technology is None:
        raise HTTPException(status_code=404, detail="technology not found")
    base_query = (
        select(Vulnerability)
        .join(
            vulnerability_technologies,
            Vulnerability.id == vulnerability_technologies.c.vulnerability_id,
        )
        .where(vulnerability_technologies.c.technology_id == technology.id)
    )
    total = int(session.scalar(select(func.count()).select_from(base_query.subquery())) or 0)
    rows = session.scalars(
        base_query
        .order_by(Vulnerability.published_at.desc().nullslast(), Vulnerability.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    technology_map = _technologies_for(session, [row.id for row in rows])
    return {
        "name": technology.name,
        "vulnerability_count": total,
        "page": page,
        "page_size": page_size,
        "results": [
            _search_item(row, None, technology_map.get(row.id, [])).model_dump(mode="json")
            for row in rows
        ],
    }


@app.get("/stats", response_model=StatsResponse)
@limiter.limit(config.API_RATE_LIMIT)
def stats(request: Request, session: SessionDependency) -> StatsResponse:
    week_ago = datetime.now(timezone.utc) - timedelta(days=7)
    total_records = int(session.scalar(select(func.count()).select_from(Vulnerability)) or 0)
    severity_counts = {
        severity: int(
            session.scalar(
                select(func.count())
                .select_from(Vulnerability)
                .where(Vulnerability.severity == severity)
            ) or 0
        )
        for severity in ("critical", "high", "medium", "low", "info", "unknown")
    }
    new_this_week = int(
        session.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.first_seen_at >= week_ago)
        ) or 0
    )
    counts_by_kind = {
        kind: int(
            session.scalar(
                select(func.count())
                .select_from(Vulnerability)
                .where(Vulnerability.record_kind == kind)
            ) or 0
        )
        for kind in ("cve", "nuclei_template", "public_disclosure")
    }
    kev_records = int(
        session.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.source == "cisa_kev")
        ) or 0
    )
    return StatsResponse(
        total_records=total_records,
        critical=severity_counts["critical"],
        high=severity_counts["high"],
        medium=severity_counts["medium"],
        low=severity_counts["low"],
        info=severity_counts["info"],
        unknown=severity_counts["unknown"],
        new_this_week=new_this_week,
        cve_records=counts_by_kind["cve"],
        nuclei_templates=counts_by_kind["nuclei_template"],
        public_disclosures=counts_by_kind["public_disclosure"],
        kev_records=kev_records,
    )


@app.get("/sources/status", response_model=list[SourceStatus])
@limiter.limit(config.API_RATE_LIMIT)
def sources_status(request: Request, session: SessionDependency) -> list[SourceStatus]:
    latest_runs = session.scalars(
        select(IngestionRun)
        .where(IngestionRun.source.is_not(None))
        .distinct(IngestionRun.source)
        .order_by(IngestionRun.source, IngestionRun.started_at.desc())
    ).all()
    seen: set[str] = set()
    result = []
    for run in latest_runs:
        if not run.source or run.source in seen:
            continue
        seen.add(run.source)
        result.append(SourceStatus(
            source=run.source,
            status=run.status,
            started_at=run.started_at,
            finished_at=run.finished_at,
            duration_ms=run.duration_ms,
            fetched_count=run.fetched_count,
            inserted_count=run.inserted_count,
            updated_count=run.updated_count,
            failed_count=run.failed_count,
            error_summary=db._safe_error_summary(run.error_summary),
        ))
    return result

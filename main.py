#!/usr/bin/env python3
"""Scheduled, database-backed vulnerability intelligence ingestion."""
from datetime import datetime, timedelta, timezone
import logging
import sys
from typing import Callable

import config
import db
from items import Item
from sources import cisa_kev, epss, hackerone, nuclei, nvd
from db import UpsertResult

logger = logging.getLogger("vuln_platform.ingestion")
NVD_MAX_WINDOW = timedelta(days=120)
CHECKPOINT_OVERLAP = timedelta(minutes=10)


def _parse_checkpoint(value: str | None, fallback: datetime) -> datetime:
    if not value:
        return fallback
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        logger.warning("invalid source checkpoint; using configured overlap")
        return fallback
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc) - CHECKPOINT_OVERLAP


def _finish_failed_run(
    run_id,
    result: UpsertResult,
    exc: Exception,
) -> None:
    failed_result = UpsertResult(
        fetched=result.fetched,
        inserted=result.inserted,
        updated=result.updated,
        skipped=result.skipped,
        failed=result.failed + 1,
    )
    try:
        db.finish_ingestion_run(
            run_id,
            failed_result,
            "failed",
            f"{type(exc).__name__}: {exc}",
        )
    except Exception as finish_error:
        logger.error(
            "could not finalize failed run (%s)",
            type(finish_error).__name__,
        )


def _ingest_regular_source(
    source: str,
    fetch_items: Callable[[], list[Item]],
    checkpoint_key: str | None = None,
    checkpoint_value: Callable[[], str] | None = None,
) -> bool:
    run_id = db.start_ingestion_run(source)
    items: list[Item] = []
    result = UpsertResult()
    try:
        items = fetch_items()
        result = db.upsert_items(items, source)
        if checkpoint_key and checkpoint_value:
            db.set_checkpoint(checkpoint_key, checkpoint_value())
        db.finish_ingestion_run(run_id, result, "success")
        logger.info(
            "ingestion complete",
            extra={
                "source": source,
                "fetched": result.fetched,
                "inserted": result.inserted,
                "updated": result.updated,
                "skipped": result.skipped,
            },
        )
        return True
    except Exception as exc:
        summary = db._safe_error_summary(str(exc))
        logger.error(
            "source ingestion failed: %s (%s): %s",
            source,
            type(exc).__name__,
            summary,
        )
        _finish_failed_run(run_id, result, exc)
        return False


def _ingest_nvd() -> bool:
    source = "nvd"
    run_id = db.start_ingestion_run(source)
    result = UpsertResult()
    now = datetime.now(timezone.utc)
    fallback = now - timedelta(hours=config.NVD_LOOKBACK_HOURS)
    cursor = _parse_checkpoint(db.get_checkpoint("nvd_mod"), fallback)
    if cursor >= now:
        cursor = fallback

    try:
        while cursor < now:
            window_end = min(cursor + NVD_MAX_WINDOW, now)
            items = nvd.fetch_modified(cursor, window_end)
            window_result = db.upsert_items(items, source)
            result = UpsertResult(
                fetched=result.fetched + window_result.fetched,
                inserted=result.inserted + window_result.inserted,
                updated=result.updated + window_result.updated,
                skipped=result.skipped + window_result.skipped,
                failed=result.failed + window_result.failed,
            )
            db.set_checkpoint("nvd_mod", window_end.isoformat())
            cursor = window_end
        db.finish_ingestion_run(run_id, result, "success")
        logger.info(
            "ingestion complete",
            extra={"source": source, "fetched": result.fetched, "inserted": result.inserted},
        )
        return True
    except Exception as exc:
        summary = db._safe_error_summary(str(exc))
        logger.error(
            "source ingestion failed: %s (%s): %s",
            source,
            type(exc).__name__,
            summary,
        )
        _finish_failed_run(run_id, result, exc)
        return False


def _checkpointed_hours(key: str, configured_hours: int, now: datetime) -> int:
    fallback = now - timedelta(hours=configured_hours)
    cursor = _parse_checkpoint(db.get_checkpoint(key), fallback)
    return max(1, int((now - cursor).total_seconds() // 3600) + 1)


def run_ingestion() -> bool:
    db.check_database_connection()
    all_succeeded = True
    all_succeeded = _ingest_nvd() and all_succeeded

    now = datetime.now(timezone.utc)
    nuclei_hours = _checkpointed_hours(
        "nuclei", config.NUCLEI_LOOKBACK_HOURS, now
    )
    all_succeeded = _ingest_regular_source(
        "nuclei",
        lambda: nuclei.fetch_recent(nuclei_hours),
        "nuclei",
        lambda: now.isoformat(),
    ) and all_succeeded

    h1_since = _parse_checkpoint(
        db.get_checkpoint("hackerone"),
        now - timedelta(hours=config.HACKTIVITY_LOOKBACK_HOURS),
    )
    all_succeeded = _ingest_regular_source(
        "hackerone",
        lambda: hackerone.fetch_since(h1_since),
        "hackerone",
        lambda: now.isoformat(),
    ) and all_succeeded

    all_succeeded = _ingest_regular_source(
        "cisa_kev",
        cisa_kev.fetch_recent,
        "cisa_kev",
        lambda: now.isoformat(),
    ) and all_succeeded

    def fetch_epss() -> list[Item]:
        cve_ids = db.get_recent_cve_ids(config.EPSS_MAX_CVES_PER_RUN)
        return epss.fetch_recent(cve_ids)

    all_succeeded = _ingest_regular_source(
        "epss",
        fetch_epss,
        "epss",
        lambda: now.isoformat(),
    ) and all_succeeded
    return all_succeeded


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    try:
        return 0 if run_ingestion() else 1
    except Exception as exc:
        logger.error(
            "ingestion stopped (%s): %s",
            type(exc).__name__,
            db._safe_error_summary(str(exc)),
        )
        return 1
    finally:
        db.dispose_engines()


if __name__ == "__main__":
    sys.exit(main())

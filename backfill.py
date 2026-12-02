#!/usr/bin/env python3
"""Manually import the configured historical window into PostgreSQL."""
from datetime import datetime, timedelta, timezone
import logging
import random
import time
from typing import Callable

import config
import db
from db import UpsertResult
from items import Item
from sources import cisa_kev, epss, hackerone, nuclei, nvd

logger = logging.getLogger("vuln_platform.backfill")
MAX_RETRIES = 4
NVD_WINDOW = timedelta(days=120)


def _retry(source: str, operation: Callable[[], list[Item]]) -> list[Item]:
    for attempt in range(MAX_RETRIES):
        try:
            return operation()
        except Exception as exc:
            if attempt == MAX_RETRIES - 1:
                logger.error(
                    "%s backfill fetch failed (%s): %s",
                    source,
                    type(exc).__name__,
                    db._safe_error_summary(str(exc)),
                )
                raise
            time.sleep(min(2 ** attempt, 30) + random.random())
    raise RuntimeError(f"{source} backfill retry limit exceeded")


def _store_source(source: str, items: list[Item], checkpoint: str, cursor: str) -> UpsertResult:
    run_id = db.start_ingestion_run(source)
    try:
        result = db.upsert_items(items, source)
        db.set_checkpoint(checkpoint, cursor)
        db.finish_ingestion_run(run_id, result, "success")
        logger.info(
            "%s backfill completed: fetched=%d inserted=%d updated=%d",
            source,
            result.fetched,
            result.inserted,
            result.updated,
        )
        return result
    except Exception as exc:
        logger.error(
            "%s backfill persistence failed (%s): %s",
            source,
            type(exc).__name__,
            db._safe_error_summary(str(exc)),
        )
        try:
            db.finish_ingestion_run(
                run_id,
                UpsertResult(fetched=len(items), failed=1),
                "failed",
                f"{type(exc).__name__}: {exc}",
            )
        except Exception:
            logger.error("%s backfill run could not be finalized", source)
        raise


def _backfill_nvd(start: datetime, end: datetime) -> None:
    cursor = start
    while cursor < end:
        window_end = min(cursor + NVD_WINDOW, end)
        items = _retry(
            "nvd",
            lambda: nvd.fetch_published_window(cursor, window_end),
        )
        _store_source("nvd", items, "nvd_pub", window_end.isoformat())
        cursor = window_end


def run_backfill(days: int | None = None) -> bool:
    db.check_database_connection()
    lookback_days = days if days is not None else config.BACKFILL_DAYS
    if lookback_days < 1:
        raise ValueError("Backfill days must be positive")
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=lookback_days)
    succeeded = True

    tasks: list[tuple[str, Callable[[], list[Item]], str]] = [
        (
            "nuclei",
            lambda: nuclei.fetch_recent(lookback_days * 24),
            end.isoformat(),
        ),
        (
            "hackerone",
            lambda: hackerone.fetch_since(start),
            end.isoformat(),
        ),
        ("cisa_kev", cisa_kev.fetch_recent, end.isoformat()),
    ]

    try:
        _backfill_nvd(start, end)
    except Exception as exc:
        succeeded = False
        logger.error(
            "NVD backfill failed (%s): %s",
            type(exc).__name__,
            db._safe_error_summary(str(exc)),
        )

    for source, fetch_items, cursor in tasks:
        try:
            items = _retry(source, fetch_items)
            _store_source(source, items, source, cursor)
        except Exception as exc:
            succeeded = False
            logger.error(
                "%s backfill failed (%s): %s",
                source,
                type(exc).__name__,
                db._safe_error_summary(str(exc)),
            )

    try:
        cve_ids = db.get_recent_cve_ids(limit=10000)
        items = _retry("epss", lambda: epss.fetch_recent(cve_ids))
        _store_source("epss", items, "epss", end.isoformat())
    except Exception as exc:
        succeeded = False
        logger.error(
            "EPSS backfill failed (%s): %s",
            type(exc).__name__,
            db._safe_error_summary(str(exc)),
        )
    return succeeded


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    try:
        return 0 if run_backfill() else 1
    except Exception as exc:
        logger.error(
            "backfill stopped (%s): %s",
            type(exc).__name__,
            db._safe_error_summary(str(exc)),
        )
        return 1
    finally:
        db.dispose_engines()


if __name__ == "__main__":
    raise SystemExit(main())

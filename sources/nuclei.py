"""Read recently changed public Nuclei template metadata without executing it."""
from datetime import datetime, timedelta, timezone
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml

import config
from items import Item, Metric

REPOSITORY_URL = "https://github.com/projectdiscovery/nuclei-templates.git"
MAX_TEMPLATE_BYTES = 1_000_000
_COMMIT_HEADER_RE = re.compile(r"^([0-9a-f]{40})\t(\d+)$")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)
_TEMPLATE_PATH_RE = re.compile(
    r"^(?:http|network|dns|ssl)/"
    r"(?:(?:cves/20\d{2}/CVE-\d{4}-\d+)|"
    r"(?:exposed-panels|default-logins|misconfiguration|takeovers|"
    r"vulnerabilities|exposures))/"
    r"[A-Za-z0-9_./-]+\.ya?ml$"
)


def _git(directory: Path, *args: str, timeout: int = 120) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(directory), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    return result.stdout


def _changed_templates(log_data: bytes) -> dict[str, tuple[str, datetime]]:
    changes: dict[str, tuple[str, datetime]] = {}
    commit_sha = ""
    commit_time: datetime | None = None
    for raw_line in log_data.decode("utf-8", errors="replace").splitlines():
        header = _COMMIT_HEADER_RE.match(raw_line)
        if header:
            commit_sha = header.group(1)
            commit_time = datetime.fromtimestamp(
                int(header.group(2)), tz=timezone.utc
            )
            continue
        parts = raw_line.split("\t", 1)
        if len(parts) != 2 or parts[0] not in {"A", "M"} or not commit_sha or not commit_time:
            continue
        path = parts[1]
        if _TEMPLATE_PATH_RE.fullmatch(path) and path not in changes:
            changes[path] = (commit_sha, commit_time)
    return changes


def _run_git_history(hours: int) -> list[tuple[str, str, datetime, bytes]]:
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=max(1, hours))
    shallow_since = since - timedelta(days=10)
    with tempfile.TemporaryDirectory(prefix="vuln-nuclei-") as temp_dir:
        repository_dir = Path(temp_dir) / "templates"
        subprocess.run(
            [
                "git", "clone", "--filter=blob:none", "--no-checkout",
                f"--shallow-since={shallow_since.date().isoformat()}",
                REPOSITORY_URL, str(repository_dir),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=300,
        )
        log_data = _git(
            repository_dir,
            "log",
            "origin/main",
            f"--since={since.isoformat()}",
            f"--until={now.isoformat()}",
            "--diff-filter=AM",
            "--no-renames",
            "--name-status",
            "--format=%H%x09%ct",
        )
        changes = _changed_templates(log_data)
        results = []
        for path, (commit_sha, commit_time) in changes.items():
            raw_yaml = _git(
                repository_dir,
                "show",
                f"{commit_sha}:{path}",
                timeout=60,
            )
            results.append((path, commit_sha, commit_time, raw_yaml))
        return results


def _template_item(
    path: str,
    commit_sha: str,
    commit_time: datetime,
    raw_yaml: bytes,
) -> Item | None:
    if len(raw_yaml) > MAX_TEMPLATE_BYTES:
        raise ValueError(f"Nuclei template exceeds size limit: {path}")
    template = yaml.safe_load(raw_yaml) or {}
    if not isinstance(template, dict):
        return None
    info = template.get("info") or {}
    if not isinstance(info, dict):
        return None

    template_id = str(template.get("id") or Path(path).stem)
    title = str(info.get("name") or template_id)
    description = str(info.get("description") or "").strip()
    severity = str(info.get("severity") or "").casefold()
    classification = info.get("classification") or {}
    if not isinstance(classification, dict):
        classification = {}
    cve_ids = classification.get("cve-id") or []
    if isinstance(cve_ids, str):
        cve_ids = [cve_ids]
    cve_ids = sorted({
        match.group(0).upper()
        for value in cve_ids
        for match in _CVE_RE.finditer(str(value))
    })
    references = info.get("reference") or []
    if isinstance(references, str):
        references = [references]
    references = [str(reference) for reference in references if isinstance(reference, str)]
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [tag.strip() for tag in tags.split(",")]
    tags = [str(tag).strip() for tag in tags if str(tag).strip()]
    cwe_ids = classification.get("cwe-id") or []
    if isinstance(cwe_ids, str):
        cwe_ids = [cwe_ids]
    cvss_score = classification.get("cvss-score")
    metrics = []
    if isinstance(cvss_score, (int, float)):
        metrics.append(Metric(
            metric_version="unknown",
            score=float(cvss_score),
            metric_source="nuclei",
            severity=severity,
            vector=str(classification.get("cvss-metrics") or ""),
        ))

    category = "CVE" if "/cves/" in path else path.split("/", 2)[1]
    technique_parts = []
    cwe_values = [str(value) for value in cwe_ids]
    if cwe_values:
        technique_parts.append("CWE: " + ", ".join(cwe_values))

    metadata = {
        "template_id": template_id,
        "template_path": path,
        "commit_sha": commit_sha,
        "commit_date": commit_time.isoformat(),
        "category": category,
    }
    return Item(
        id=f"nuclei:{path}",
        source=f"Nuclei/{category}",
        title=title,
        url=f"https://github.com/projectdiscovery/nuclei-templates/blob/{commit_sha}/{path}",
        published_at=commit_time.isoformat(),
        source_updated_at=commit_time.isoformat(),
        severity=severity,
        cvss=float(cvss_score) if isinstance(cvss_score, (int, float)) else None,
        description=description,
        technique="\n".join(technique_parts),
        cve_id=cve_ids[0] if cve_ids else None,
        cwe=cwe_values,
        references=references,
        tags=tags,
        metrics=metrics,
        source_metadata=metadata,
    )


def fetch_recent(hours: int | None = None) -> list[Item]:
    lookback = hours or config.NUCLEI_LOOKBACK_HOURS
    items = []
    for path, commit_sha, commit_time, raw_yaml in _run_git_history(lookback):
        item = _template_item(path, commit_sha, commit_time, raw_yaml)
        if item is not None:
            items.append(item)
    return items

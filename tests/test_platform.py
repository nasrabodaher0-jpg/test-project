Get-Content .\tests\test_platform.py | Select-Object -Skip 38 -First 1from datetime import datetime, timezone
from uuid import uuid4

import pytest
import yaml
from fastapi.testclient import TestClient

import api
import config
import db
from sources import nvd, nuclei


def test_source_aliases_normalize_to_database_sources():
    assert db._normalize_source("NVD") == "nvd"
    assert db._normalize_source("Nuclei/exposed-panels") == "nuclei"
    assert db._normalize_source("HackerOne") == "hackerone"
    assert db._normalize_source("CISA KEV") == "cisa_kev"
    assert db._normalize_source("EPSS") == "epss"


def test_severity_normalizes_source_variants():
    assert db._severity("NONE") == "info"
    assert db._severity("Moderate") == "medium"
    assert db._severity("unexpected") == "unknown"


def test_technology_extraction_uses_canonical_names():
    assert db.extract_technologies(
        "WordPress, PostgreSQL, Node.js, and Kubernetes"
    ) == ["Kubernetes", "Node.js", "PostgreSQL", "WordPress"]
    assert db.extract_technologies("No named platform here") == []


def test_safe_error_summary_redacts_credentials_and_database_urls():
    summary = db._safe_error_summary(
        "token=abc123 access_token=ghp_dummy Authorization: Bearer secret "
        "Authorization: Basic abcdef "
        "postgresql://user:password@db.example/app"
    )
    assert "abc123" not in summary
    assert "secret" not in summary
    assert "abcdef" not in summary
    assert "ghp_dummy" not in summary
    assert "user:password" not in summary
    assert "[REDACTED]" in summary


def test_nvd_adapter_normalizes_cvss_cwe_and_dates(monkeypatch):
    monkeypatch.setattr(config, "NVD_MIN_CVSS", 0)
    item = nvd._item_from_cve({
        "id": "CVE-2025-1234",
        "published": "2025-01-02T03:04:05.000",
        "lastModified": "2025-01-03T03:04:05.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "A test vulnerability."}],
        "weaknesses": [{
            "description": [{"lang": "en", "value": "CWE-79"}],
        }],
        "metrics": {
            "cvssMetricV31": [{
                "source": "nvd@nist.gov",
                "baseSeverity": "HIGH",
                "cvssData": {
                    "version": "3.1",
                    "baseScore": 8.1,
                    "vectorString": "CVSS:3.1/AV:N/AC:L",
                },
            }],
        },
        "references": [{"url": "https://example.test/advisory"}],
    })

    assert item is not None
    assert item.cve_id == "CVE-2025-1234"
    assert item.severity == "high"
    assert item.cvss == 8.1
    assert item.cwe == ["CWE-79"]
    assert item.metrics[0].metric_version == "3.1"
    assert item.published_at.startswith("2025-01-02")


def test_nuclei_adapter_reads_template_metadata_without_execution():
    item = nuclei._template_item(
        "http/exposed-panels/sample.yaml",
        "a" * 40,
        datetime(2025, 1, 2, tzinfo=timezone.utc),
        b"""id: sample-panel
info:
  name: Sample Admin Panel
  description: Publicly identifies a vendor admin panel.
  severity: info
  tags: panel, vendor
http:
  - method: GET
    path:
      - '{{BaseURL}}/admin'
    matchers:
      - type: word
        words:
          - 'Sign in'
""",
    )

    assert item is not None
    assert item.source == "Nuclei/exposed-panels"
    assert "{{BaseURL}}/admin" not in item.technique
    assert "Sign in" not in item.technique
    assert item.source_metadata["category"] == "exposed-panels"


def test_nuclei_yaml_parser_rejects_python_object_constructors():
    with pytest.raises(yaml.YAMLError):
        nuclei._template_item(
            "http/exposures/malicious.yaml",
            "b" * 40,
            datetime.now(timezone.utc),
            b"!!python/object/apply:os.system ['echo unsafe']",
        )


def test_api_health_is_available_without_database_configuration():
    client = TestClient(api.app)
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_api_exposes_only_read_methods():
    public_methods = {
        method
        for route in api.app.routes
        for method in getattr(route, "methods", set())
        if not route.path.startswith("/openapi")
    }
    assert "GET" in public_methods
    assert not ({"POST", "PUT", "PATCH", "DELETE"} & public_methods)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a%b", r"a\%b"),
        ("a_b", r"a\_b"),
        (r"a\b", r"a\\b"),
    ],
)
def test_search_like_escapes_wildcards(text, expected):
    assert api._escape_like(text) == expected


def test_vulnerability_detail_rejects_unknown_uuid_without_database():
    class EmptySession:
        def get(self, model, identifier):
            return None

    def override_session():
        yield EmptySession()

    api.app.dependency_overrides[api._session] = override_session
    try:
        client = TestClient(api.app)
        response = client.get(f"/vulnerabilities/{uuid4()}")
    finally:
        api.app.dependency_overrides.clear()
    assert response.status_code == 404

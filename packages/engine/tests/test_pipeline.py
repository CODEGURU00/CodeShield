"""End-to-end deterministic scan pipeline tests.

The pipeline runs the real Gitleaks binary on a fixture repository and talks
HTTP to an in-process mock for the OSV.dev and FIRST EPSS APIs. Syft and
OSV-Scanner binaries are deliberately not configured so the transparent
fallback modes are exercised and asserted.
"""

from __future__ import annotations

import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from codeshield_engine.errors import ScannerError
from codeshield_engine.pipeline import (
    ScanOptions,
    ToolPaths,
    run_scan_from_archive,
    run_scan_from_dir,
)
from codeshield_engine.scanners.sbom import NATIVE_GENERATOR_NAME

from conftest import fake_github_token

LODASH_RECORD: dict[str, Any] = {
    "id": "GHSA-test-lodash",
    "aliases": ["CVE-2021-23337", "GHSA-test-lodash"],
    "summary": "Command Injection in lodash",
    "details": "Versions of lodash prior to 4.17.21 are vulnerable to command injection via template.",
    "published": "2021-03-08T15:35:02Z",
    "modified": "2023-11-08T04:06:24Z",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ],
    "references": [
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"},
        {"type": "WEB", "url": "https://github.com/advisories/GHSA-test-lodash"},
    ],
    "database_specific": {"cwe_ids": ["CWE-77", "CWE-94"], "severity": "HIGH"},
}

REQUESTS_RECORD: dict[str, Any] = {
    "id": "GHSA-test-requests",
    "aliases": ["CVE-2023-32681"],
    "summary": "Unintended leak of Proxy-Authorization header in requests",
    "details": "When a user is redirected, requests may leak the Proxy-Authorization header.",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.3.0"}, {"fixed": "2.32.0"}]}],
        }
    ],
    "references": [{"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-test-requests"}],
}

ADVISORIES = {
    "GHSA-test-lodash": LODASH_RECORD,
    "GHSA-test-requests": REQUESTS_RECORD,
}
EPSS_SCORES = {"CVE-2021-23337": "0.4"}


class _MockApiHandler(BaseHTTPRequestHandler):
    server_version = "CodeShieldMockAPI/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        return

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        parsed = urlparse(self.path)
        if parsed.path != "/v1/querybatch":
            self._send_json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        results = []
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.batch_calls += 1  # type: ignore[attr-defined]
            self.server.last_batch = body  # type: ignore[attr-defined]
        for query in body.get("queries", []):
            package = query.get("package", {})
            name = str(package.get("name", "")).lower()
            version = query.get("version")
            vulns: list[dict[str, str]] = []
            if name == "lodash" and version == "4.17.15":
                vulns.append({"id": "GHSA-test-lodash", "modified": "2023-11-08T04:06:24Z"})
            if name == "requests" and version == "2.31.0":
                vulns.append({"id": "GHSA-test-requests", "modified": "2024-05-20T00:00:00Z"})
                vulns.append({"id": "GHSA-missing", "modified": "2024-01-01T00:00:00Z"})
            results.append({"vulns": vulns} if vulns else {})
        self._send_json(200, {"results": results})

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parsed = urlparse(self.path)
        if parsed.path.startswith("/v1/vulns/"):
            vuln_id = parsed.path.rsplit("/", 1)[-1]
            record = ADVISORIES.get(vuln_id)
            if record is None:
                self._send_json(404, {"error": "not found"})
                return
            self._send_json(200, record)
            return
        if parsed.path == "/data/v1/epss":
            params = parse_qs(parsed.query)
            cves = params.get("cve", [""])[0].split(",")
            rows = [{"cve": cve, "epss": EPSS_SCORES[cve]} for cve in cves if cve in EPSS_SCORES]
            self._send_json(200, {"status": "OK", "data": rows})
            return
        self._send_json(404, {"error": "not found"})


class MockApiServer:
    def __init__(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockApiHandler)
        self.server.lock = threading.Lock()  # type: ignore[attr-defined]
        self.server.batch_calls = 0  # type: ignore[attr-defined]
        self.server.last_batch = None  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> "MockApiServer":
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


@pytest.fixture()
def fixture_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    token = fake_github_token()
    (repo / "package.json").write_text(
        json.dumps(
            {
                "name": "demo-app",
                "version": "1.0.0",
                "dependencies": {"lodash": "4.17.15", "express": "^4.17.1"},
                "devDependencies": {"jest": "29.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (repo / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "demo-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {
                        "name": "demo-app",
                        "dependencies": {"express": "^4.17.1", "lodash": "4.17.15"},
                        "devDependencies": {"jest": "29.0.0"},
                    },
                    "node_modules/express": {
                        "version": "4.17.1",
                        "license": "MIT",
                        "dependencies": {"accepts": "~1.3.7", "lodash": "4.17.15"},
                    },
                    "node_modules/accepts": {
                        "version": "1.3.7",
                        "license": "MIT",
                        "dependencies": {"mime-types": "2.1.35"},
                    },
                    "node_modules/mime-types": {"version": "2.1.35", "license": "MIT"},
                    "node_modules/lodash": {"version": "4.17.15", "license": "MIT"},
                    "node_modules/jest": {"version": "29.0.0", "dev": True, "license": "MIT"},
                },
            }
        ),
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("requests==2.31.0\nFlask>=2.0\n", encoding="utf-8")
    (repo / "src" / "app.js").write_text(
        f"export const config = {{ token: '{token}', region: 'eu-west-1' }};\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text("# Demo app\n\nFixture repository for pipeline tests.\n", encoding="utf-8")
    # Untrusted config inside the repo that would disable all Gitleaks rules.
    (repo / ".gitleaks.toml").write_text("title = 'evil'\n[extend]\nuseDefault = false\n", encoding="utf-8")
    return repo, token


def _tools(base_url: str, gitleaks_path: Path, config_path: Path) -> ToolPaths:
    return ToolPaths(
        syft=None,
        osv_scanner=None,
        gitleaks=str(gitleaks_path),
        gitleaks_config=str(config_path),
        osv_api_base=base_url,
        epss_api_url=f"{base_url}/data/v1/epss",
    )


def test_full_pipeline_with_fallbacks_and_real_gitleaks(
    tmp_path: Path,
    fixture_repo: tuple[Path, str],
    gitleaks_path: Path,
    gitleaks_config: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, token = fixture_repo
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")

    with MockApiServer() as api:
        tools = _tools(api.base_url, gitleaks_path, gitleaks_config)
        result = run_scan_from_dir(
            repo,
            tools=tools,
            options=ScanOptions(scanner_timeout=30, gitleaks_timeout=60),
            work_root=tmp_path,
        )
        batch = api.server.last_batch  # type: ignore[attr-defined]
        batch_calls = api.server.batch_calls  # type: ignore[attr-defined]

    # ---- SBOM fallback ------------------------------------------------
    assert result.sbom["bomFormat"] == "CycloneDX"
    assert result.sbom["specVersion"] == "1.5"
    assert result.sbom_sha256 and len(result.sbom_sha256) == 64
    sbom_mode = result.scanner_versions["sbom"]
    assert sbom_mode["mode"] == "fallback"
    assert sbom_mode["producer"] == NATIVE_GENERATOR_NAME
    assert sbom_mode["primary"] == "syft"
    assert sbom_mode["fallback_reason"]
    assert sbom_mode["package_count"] == 7
    assert sbom_mode["unknown_version_count"] == 1  # Flask>=2.0 has no concrete version

    # ---- Vulnerability fallback --------------------------------------
    assert batch_calls == 1
    queried = sorted((q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in batch["queries"])
    assert queried == [
        ("PyPI", "requests", "2.31.0"),
        ("npm", "accepts", "1.3.7"),
        ("npm", "express", "4.17.1"),
        ("npm", "jest", "29.0.0"),
        ("npm", "lodash", "4.17.15"),
        ("npm", "mime-types", "2.1.35"),
    ]
    vuln_mode = result.scanner_versions["vulnerabilities"]
    assert vuln_mode["mode"] == "fallback"
    assert vuln_mode["producer"] == "osv.dev-api"
    assert vuln_mode["primary"] == "osv-scanner"
    assert vuln_mode["fallback_reason"]
    assert vuln_mode["queries"] == 6
    assert vuln_mode["requests"] == 4  # 1 batch + 3 advisory detail lookups
    assert vuln_mode["unique_advisories"] == 3
    assert vuln_mode["reported_matches"] == 2
    assert vuln_mode["missing_advisories"] == ["GHSA-missing"]
    assert vuln_mode["epss"] == {"requested_cves": 2, "returned": 1, "failed": False, "error": None}

    # ---- Secrets (primary, real Gitleaks) ----------------------------
    secrets_mode = result.scanner_versions["secrets"]
    assert secrets_mode["mode"] == "primary"
    assert secrets_mode["producer"] == "gitleaks"
    assert secrets_mode["version"] and "8." in secrets_mode["version"]
    assert secrets_mode["findings"] == 1
    assert secrets_mode["repo_configs_ignored"] == [".gitleaks.toml"]

    # ---- Findings and risk -------------------------------------------
    assert result.stats["findings_total"] == 3
    assert result.stats["vulnerabilities"] == 2
    assert result.stats["secrets"] == 1
    assert result.stats["severity_counts"] == {"critical": 1, "high": 2, "medium": 0, "low": 0}
    assert result.stats["packages"] == 7
    assert result.stats["unsupported_components"] == 0
    assert result.stats["unknown_versions"] == 1

    by_key = {f.finding_key: f for f in result.findings}
    assert list(by_key) == [f.finding_key for f in result.findings]
    assert [f.risk_score for f in result.findings] == [80.0, 79.3, 64.0]

    # --- lodash vulnerability ---
    lodash = next(f for f in result.findings if f.advisory_id == "GHSA-test-lodash")
    assert lodash.finding_type == "vulnerability"
    assert lodash.finding_key == "vuln:npm:lodash:4.17.15:GHSA-test-lodash"
    assert lodash.package_ecosystem == "npm" and lodash.package_name == "lodash" and lodash.package_version == "4.17.15"
    assert lodash.purl == "pkg:npm/lodash@4.17.15"
    assert lodash.cvss_score == 9.8
    assert lodash.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert lodash.severity_label == "CRITICAL"  # CVSS qualitative label kept separate from priority
    assert lodash.risk_severity == "high"
    assert lodash.fixed_versions == ["4.17.21"]
    assert lodash.aliases == ["CVE-2021-23337", "GHSA-test-lodash"]
    # The merged catalog record keeps the first-seen manifest source, so the
    # finding points at the declaring section in package.json.
    assert lodash.locations == ["package.json#dependencies"]
    factors = lodash.risk_factors
    assert factors["model_version"] == "codeshield-risk-v1"
    assert (factors["factors"]["S"]["value"], factors["factors"]["E"]["value"]) == (98.0, 40.0)
    assert (factors["factors"]["X"]["value"], factors["factors"]["C"]["value"]) == (100.0, 75.0)
    assert factors["factors"]["S"]["unknown"] is False and factors["factors"]["E"]["unknown"] is False
    assert factors["flags"] == []
    assert factors["dependency_context"] == {
        "direct": True,
        "scope": "production",
        "dependents_count": 2,
        "evidence": factors["dependency_context"]["evidence"],
    }
    assert factors["epss"] == {"cve": "CVE-2021-23337", "status": "available", "probability": 0.4}
    assert lodash.advisory is not None and lodash.advisory["fixed_versions"] == ["4.17.21"]
    assert lodash.advisory["cwes"] == ["CWE-77", "CWE-94"]

    # --- requests vulnerability: missing evidence stays unknown ---
    requests_finding = next(f for f in result.findings if f.advisory_id == "GHSA-test-requests")
    assert requests_finding.risk_severity == "high" and requests_finding.risk_score == 64.0
    assert requests_finding.cvss_score is None and requests_finding.severity_label is None
    assert requests_finding.fixed_versions == ["2.32.0"]
    rfactors = requests_finding.risk_factors
    assert rfactors["factors"]["S"]["value"] == 50.0 and rfactors["factors"]["S"]["unknown"] is True
    assert rfactors["factors"]["E"]["value"] == 50.0 and rfactors["factors"]["E"]["unknown"] is True
    assert rfactors["factors"]["X"]["value"] == 100.0
    assert rfactors["factors"]["C"]["value"] == 70.0 and rfactors["factors"]["C"]["unknown"] is True
    assert set(rfactors["flags"]) == {"severity_unknown", "epss_unknown", "criticality_graph_unavailable"}
    assert len(rfactors["unknowns"]) == 3
    assert rfactors["epss"] == {"cve": "CVE-2023-32681", "status": "not_returned", "probability": None}

    # --- secret finding: redacted, never persisted ---
    secret = next(f for f in result.findings if f.finding_type == "secret")
    assert secret.risk_score == 80.0 and secret.risk_severity == "critical"
    assert secret.finding_key == "secret:github-pat:src/app.js:1"
    assert secret.title == "Potential secret (github-pat) in src/app.js:1"
    assert secret.locations == ["src/app.js"]
    assert secret.advisory is None and secret.fixed_versions == []
    assert secret.secret is not None
    assert secret.secret["rule_id"] == "github-pat" and secret.secret["file_path"] == "src/app.js"
    assert secret.secret["line"] == 1
    assert set(secret.secret) == {
        "rule_id", "description", "file_path", "line", "end_line",
        "column", "end_column", "entropy", "tags", "fingerprint",
    }
    dumped = json.dumps(
        {
            "findings": [f.to_dict() for f in result.findings],
            "sbom": result.sbom,
            "scanner_versions": result.scanner_versions,
            "manifest_summary": result.manifest_summary,
            "warnings": result.warnings,
            "stats": result.stats,
            "licenses": [r.to_dict() for r in result.license_records],
        }
    )
    assert token not in dumped
    assert "ghp_" not in dumped

    # ---- Licenses ----------------------------------------------------
    assert result.license_summary == {"permissive": 5, "weak_copyleft": 0, "strong_copyleft": 0, "unknown": 2}
    licenses = {r.name: r for r in result.license_records}
    assert licenses["lodash"].assessment.category == "permissive"
    assert licenses["flask"].assessment.category == "unknown"
    assert licenses["flask"].assessment.needs_review is True
    assert licenses["flask"].version is None
    assert all(len(r.assessment.summary) <= 500 for r in result.license_records)

    # ---- Warnings expose every transparent fallback ------------------
    joined = "\n".join(result.warnings)
    assert "SBOM fallback active" in joined
    assert "Vulnerability scanner fallback active" in joined
    assert "Repository-supplied Gitleaks configuration was ignored" in joined
    assert "EPSS enrichment unavailable" not in joined

    # ---- Manifest summary -------------------------------------------
    assert result.manifest_summary["graph_ecosystems"] == ["npm"]
    assert result.manifest_summary["declared_dependencies"] == 5  # lodash, express, jest, requests, flask
    assert result.manifest_summary["unsupported_manifest_count"] == 0
    assert "archive" not in result.stats  # archive stats are only recorded for archive runs
    assert result.duration_ms >= 0

    # ---- Determinism across runs ------------------------------------
    with MockApiServer() as api2:
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        second = run_scan_from_dir(
            repo,
            tools=_tools(api2.base_url, gitleaks_path, gitleaks_config),
            options=ScanOptions(scanner_timeout=30, gitleaks_timeout=60),
            work_root=tmp_path,
        )
    first_scores = [(f.finding_key, f.risk_score, f.risk_factors["factors"]) for f in result.findings]
    second_scores = [(f.finding_key, f.risk_score, f.risk_factors["factors"]) for f in second.findings]
    assert first_scores == second_scores
    assert result.manifest_summary == second.manifest_summary


def test_pipeline_missing_gitleaks_fails_loudly(
    fixture_repo: tuple[Path, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, _ = fixture_repo
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    with MockApiServer() as api:
        tools = ToolPaths(
            syft=None,
            osv_scanner=None,
            gitleaks=None,
            osv_api_base=api.base_url,
            epss_api_url=f"{api.base_url}/data/v1/epss",
        )
        with pytest.raises(ScannerError) as excinfo:
            run_scan_from_dir(repo, tools=tools, options=ScanOptions(scanner_timeout=30, gitleaks_timeout=60))
    assert excinfo.value.code == "SCANNER_UNAVAILABLE"
    assert "Gitleaks" in excinfo.value.message


def test_pipeline_strict_mode_refuses_fallbacks(
    fixture_repo: tuple[Path, str],
    gitleaks_path: Path,
    gitleaks_config: Path,
) -> None:
    repo, _ = fixture_repo
    tools = ToolPaths(syft=None, osv_scanner=None, gitleaks=str(gitleaks_path), gitleaks_config=str(gitleaks_config))
    with pytest.raises(ScannerError) as excinfo:
        run_scan_from_dir(repo, tools=tools, options=ScanOptions(allow_native_fallback=False))
    assert excinfo.value.code == "SCANNER_UNAVAILABLE"
    assert "Syft" in excinfo.value.message


def test_run_scan_from_archive_extracts_safely(
    tmp_path: Path,
    fixture_repo: tuple[Path, str],
    gitleaks_path: Path,
    gitleaks_config: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, _token = fixture_repo
    archive = tmp_path / "fixture.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(repo.rglob("*")):
            if path.is_file():
                zf.write(path, arcname=f"demo-repo/{path.relative_to(repo).as_posix()}")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    with MockApiServer() as api:
        result = run_scan_from_archive(
            archive,
            tools=_tools(api.base_url, gitleaks_path, gitleaks_config),
            options=ScanOptions(scanner_timeout=30, gitleaks_timeout=60),
            work_root=tmp_path,
        )
    assert result.stats["archive"]["file_count"] == 6  # 5 repo files + .gitleaks.toml
    assert result.stats["findings_total"] == 3
    assert [f.risk_score for f in result.findings] == [80.0, 79.3, 64.0]
    assert {f.secret["file_path"] for f in result.findings if f.secret} == {"src/app.js"}
    # Findings contain repo-relative paths, never the temp extraction directory.
    for finding in result.findings:
        for location in finding.locations:
            assert "codeshield-scan-" not in location and not Path(location).is_absolute()


def test_pipeline_reports_progress_and_package_rows(
    tmp_path: Path,
    fixture_repo: tuple[Path, str],
    gitleaks_path: Path,
    gitleaks_config: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, _token = fixture_repo
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    events: list[tuple[str, str]] = []

    def progress(level: str, message: str) -> None:
        events.append((level, message))
        # A failing progress sink must never abort a scan.
        raise RuntimeError("progress sink failed")

    with MockApiServer() as api:
        result = run_scan_from_dir(
            repo,
            tools=_tools(api.base_url, gitleaks_path, gitleaks_config),
            options=ScanOptions(scanner_timeout=30, gitleaks_timeout=60),
            work_root=tmp_path,
            progress=progress,
        )

    levels = {level for level, _ in events}
    messages = [message for _, message in events]
    assert levels <= {"info", "warning"}
    assert "Analyzing repository manifests and lockfiles." in messages
    assert any(message.startswith("Manifest analysis found ") for message in messages)
    assert any(message.startswith("SBOM stage complete via codeshield-native-cataloger (fallback)") for message in messages)
    assert any(message.startswith("Vulnerability stage complete via osv.dev-api (fallback)") for message in messages)
    assert any("Secret scan complete via Gitleaks" in message for message in messages)
    assert "Risk scoring complete: 3 finding(s) normalized." in messages
    assert "warning" in levels
    assert all(len(message) <= 500 for message in messages)

    # Package rows mirror the SBOM: 7 packages (5 npm, 2 PyPI incl. one unknown version).
    assert len(result.packages) == result.package_count == 7
    by_name = {(row["ecosystem"], row["name"]): row for row in result.packages}
    assert set(by_name) == {
        ("npm", "accepts"),
        ("npm", "express"),
        ("npm", "jest"),
        ("npm", "lodash"),
        ("npm", "mime-types"),
        ("PyPI", "flask"),
        ("PyPI", "requests"),
    }
    lodash = by_name[("npm", "lodash")]
    assert lodash["version"] == "4.17.15"
    assert lodash["version_spec"] == "4.17.15"
    assert lodash["purl"] == "pkg:npm/lodash@4.17.15"
    assert lodash["locations"] == ["package.json#dependencies"]
    assert lodash["licenses"] == ["MIT"]
    assert lodash["license_category"] == "permissive"
    assert lodash["license_review_required"] is False
    assert lodash["direct"] is True and lodash["scope"] == "production"

    flask = by_name[("PyPI", "flask")]
    assert flask["raw_name"] == "flask"
    assert flask["version"] is None
    assert flask["version_spec"] == ">=2.0"
    assert flask["license_category"] == "unknown"
    assert flask["license_review_required"] is True
    assert flask["direct"] is True and flask["scope"] == "production"

    requests_row = by_name[("PyPI", "requests")]
    assert requests_row["version"] == "2.31.0"
    assert requests_row["purl"] == "pkg:pypi/requests@2.31.0"
    # requirements.txt has no license metadata: unknown, flagged for review.
    assert requests_row["licenses"] == []
    assert requests_row["license_category"] == "unknown"
    assert requests_row["license_review_required"] is True

    jest = by_name[("npm", "jest")]
    assert jest["direct"] is True and jest["scope"] == "development"
    assert by_name[("npm", "mime-types")]["direct"] is False

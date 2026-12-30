"""CycloneDX SBOM construction and parsing.

Two producers share one parser:

* **Syft** (primary, Linux/Docker): runs in an isolated subprocess and writes a
  CycloneDX JSON document.
* **Native cataloger** (transparent fallback): builds a real CycloneDX 1.5 JSON
  document from parsed manifests and lockfiles when the Syft binary cannot be
  executed on the host. The scan record always states which producer was used.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from packageurl import PackageURL

from ..errors import ScannerError
from ..sandbox import run_command, sanitized_env
from ..scanners.manifests import RepoAnalysis
from .normalize import (
    ECOSYSTEM_CARGO,
    ECOSYSTEM_NPM,
    ECOSYSTEM_PYPI,
    ECOSYSTEM_TO_PURL_TYPE,
    PURL_TYPE_TO_ECOSYSTEM,
    normalize_name,
    normalize_version,
)

NATIVE_GENERATOR_NAME = "codeshield-native-cataloger"


@dataclass(frozen=True)
class PackageInfo:
    ecosystem: str
    name: str
    raw_name: str
    version: str | None
    version_raw: str
    purl: str
    licenses: tuple[str, ...] = ()
    found_by: tuple[str, ...] = ()
    locations: tuple[str, ...] = ()


@dataclass
class ParsedSbom:
    packages: list[PackageInfo] = field(default_factory=list)
    unsupported_components: int = 0
    total_components: int = 0
    unknown_version_count: int = 0


def make_purl(ecosystem: str, raw_name: str, version: str | None) -> str:
    """Build a canonical PURL for the supported ecosystems."""
    purl_type = ECOSYSTEM_TO_PURL_TYPE[ecosystem]
    namespace: str | None = None
    name = raw_name
    if ecosystem == ECOSYSTEM_NPM and raw_name.startswith("@") and "/" in raw_name:
        namespace, name = raw_name.split("/", 1)
    elif ecosystem == ECOSYSTEM_PYPI:
        name = normalize_name(ECOSYSTEM_PYPI, raw_name)
    return PackageURL(type=purl_type, namespace=namespace, name=name, version=version).to_string()


def _extract_licenses(component: dict[str, Any]) -> list[str]:
    out: list[str] = []
    licenses = component.get("licenses")
    if not isinstance(licenses, list):
        return out
    for item in licenses:
        if not isinstance(item, dict):
            continue
        expression = item.get("expression")
        if isinstance(expression, str) and expression.strip():
            out.append(expression.strip())
            continue
        license_obj = item.get("license")
        if isinstance(license_obj, dict):
            for key in ("id", "name"):
                value = license_obj.get(key)
                if isinstance(value, str) and value.strip():
                    out.append(value.strip())
                    break
    return list(dict.fromkeys(out))


def _extract_properties(component: dict[str, Any]) -> dict[str, list[str]]:
    props: dict[str, list[str]] = {}
    for item in component.get("properties") or []:
        if isinstance(item, dict):
            name = item.get("name")
            value = item.get("value")
            if isinstance(name, str) and value is not None:
                props.setdefault(name, []).append(str(value))
    return props


def _iter_components(components: Any, depth: int = 0) -> Iterable[dict[str, Any]]:
    if not isinstance(components, list) or depth > 6:
        return
    for component in components:
        if isinstance(component, dict):
            yield component
            yield from _iter_components(component.get("components"), depth + 1)


def parse_cyclonedx(document: dict[str, Any]) -> ParsedSbom:
    """Parse CycloneDX JSON into normalized package records for supported ecosystems."""
    merged: dict[tuple[str, str, str], PackageInfo] = {}
    parsed = ParsedSbom()
    components = list(_iter_components(document.get("components")))
    parsed.total_components = len(components)

    for component in components:
        purl_str = component.get("purl")
        if not isinstance(purl_str, str) or not purl_str.startswith("pkg:"):
            parsed.unsupported_components += 1
            continue
        try:
            purl = PackageURL.from_string(purl_str)
        except ValueError:
            parsed.unsupported_components += 1
            continue
        ecosystem = PURL_TYPE_TO_ECOSYSTEM.get(purl.type)
        if not ecosystem:
            parsed.unsupported_components += 1
            continue

        name_part = purl.name or ""
        raw_name = f"{purl.namespace}/{name_part}" if purl.namespace else name_part
        if ecosystem == ECOSYSTEM_NPM and purl.namespace and not purl.namespace.startswith("@"):
            raw_name = f"@{purl.namespace}/{name_part}"
        if not raw_name:
            parsed.unsupported_components += 1
            continue
        # PURL canonicalization lowercases PyPI names (Flask -> flask), so keep
        # the document's display name when it denotes the same package.
        component_name = component.get("name")
        if isinstance(component_name, str):
            candidate = component_name.strip()
            if candidate and normalize_name(ecosystem, candidate) == normalize_name(ecosystem, raw_name):
                raw_name = candidate

        props = _extract_properties(component)
        found_by = tuple(
            value for key, values in props.items() if key.startswith("syft:package:foundBy") for value in values
        )
        locations: list[str] = []
        native_locations: list[str] = []
        native_sources: list[str] = []
        for key, values in props.items():
            if key.startswith("syft:location:") and key.endswith(":path"):
                locations.extend(values)
            elif key == "codeshield:location":
                native_locations.extend(values)
            elif key == "codeshield:source":
                native_sources.extend(values)
        # Native SBOMs carry both a file-level source and a precise location
        # (lockfile entry or manifest section); prefer the precise one.
        locations.extend(native_locations or native_sources)

        raw_version_value = purl.version if purl.version is not None else component.get("version")
        if raw_version_value is not None:
            raw_version = str(raw_version_value)
        else:
            # Native SBOMs record the manifest's declared spec (e.g. ">=2.0") for
            # packages without a resolved version, so keep it as the raw spec.
            declared_specs = props.get("codeshield:version_spec") or []
            raw_version = declared_specs[-1] if declared_specs and declared_specs[-1] else "unknown"
        version = normalize_version(ecosystem, raw_version)
        if version is None:
            parsed.unknown_version_count += 1

        normalized_name = normalize_name(ecosystem, raw_name)
        licenses = tuple(_extract_licenses(component))
        key = (ecosystem, normalized_name.lower(), version or "~unknown")
        existing = merged.get(key)
        if existing:
            merged[key] = PackageInfo(
                ecosystem=existing.ecosystem,
                name=existing.name,
                raw_name=existing.raw_name,
                version=existing.version,
                version_raw=existing.version_raw,
                purl=existing.purl,
                licenses=tuple(dict.fromkeys([*existing.licenses, *licenses])),
                found_by=tuple(dict.fromkeys([*existing.found_by, *found_by])),
                locations=tuple(dict.fromkeys([*existing.locations, *locations])),
            )
        else:
            merged[key] = PackageInfo(
                ecosystem=ecosystem,
                name=normalized_name,
                raw_name=raw_name,
                version=version,
                version_raw=raw_version,
                purl=make_purl(ecosystem, raw_name, version),
                licenses=licenses,
                found_by=found_by,
                locations=tuple(dict.fromkeys(locations)),
            )

    parsed.packages = sorted(merged.values(), key=lambda p: (p.ecosystem, p.name.lower(), p.version or "~unknown"))
    return parsed


def build_native_cyclonedx(analysis: RepoAnalysis, *, tool_version: str) -> dict[str, Any]:
    """Build a CycloneDX 1.5 document from manifest analysis (no external binary)."""
    components: list[dict[str, Any]] = []
    for pkg in analysis.packages:
        purl = make_purl(pkg.ecosystem, pkg.raw_name, pkg.version)
        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": pkg.name,
            "purl": purl,
        }
        if pkg.version is not None:
            entry["version"] = pkg.version
        if pkg.licenses:
            encoded: list[dict[str, Any]] = []
            for lic in pkg.licenses:
                if any(op in lic for op in (" OR ", " AND ", " WITH ", "(", ")")):
                    encoded.append({"expression": lic})
                else:
                    encoded.append({"license": {"name": lic}})
            entry["licenses"] = encoded
        properties = [
            {"name": "codeshield:source", "value": pkg.source},
            {"name": "codeshield:location", "value": pkg.location},
            {"name": "codeshield:cataloger", "value": NATIVE_GENERATOR_NAME},
        ]
        if pkg.version is None:
            properties.append({"name": "codeshield:version_unknown", "value": "true"})
            properties.append({"name": "codeshield:version_spec", "value": pkg.version_raw})
        entry["properties"] = properties
        components.append(entry)

    # Deterministic document: no wall-clock timestamp, and the serial number is
    # derived from the canonical component list so identical inputs reproduce
    # the exact same SBOM bytes and SHA-256 on every run.
    canonical = json.dumps(components, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(f"{NATIVE_GENERATOR_NAME}@{tool_version}\n{canonical}".encode("utf-8")).digest()
    serial = uuid.UUID(bytes=digest[:16], version=5)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": NATIVE_GENERATOR_NAME,
                        "version": tool_version,
                    }
                ]
            },
            "properties": [
                {"name": "codeshield:generator_mode", "value": "native-fallback"},
            ],
        },
        "components": components,
    }


def sdk_ecosystems_present(packages: list[PackageInfo]) -> list[str]:
    return sorted({pkg.ecosystem for pkg in packages})


def build_syft_command(binary: str, source_dir: str, output_file: str) -> list[str]:
    """Exact argument vector for Syft 1.x directory SBOM generation."""
    return [
        binary,
        "scan",
        f"dir:{source_dir}",
        "-o",
        f"cyclonedx-json={output_file}",
        "-q",
    ]


def run_syft(
    binary: str,
    source_dir: str | os.PathLike[str],
    *,
    work_dir: str | os.PathLike[str] | None = None,
    timeout: float = 240.0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run Syft against a directory and return (CycloneDX JSON, run metadata)."""
    src = str(Path(source_dir))
    with tempfile.TemporaryDirectory(prefix="codeshield-syft-", dir=str(work_dir) if work_dir else None) as tmp:
        output_file = str(Path(tmp) / "sbom.cdx.json")
        args = build_syft_command(binary, src, output_file)
        env = sanitized_env({"SYFT_CHECK_FOR_APP_UPDATE": "false", "SYFT_SILENCE_DEPRECATION": "true"})
        started = time.monotonic()
        try:
            cmd = run_command(args, cwd=tmp, timeout=timeout, env=env, error_cls=ScannerError, error_prefix="SCANNER")
        except ScannerError as exc:
            if exc.code.endswith("_TIMEOUT"):
                raise ScannerError("SCANNER_TIMEOUT", "Syft exceeded its execution deadline.") from exc
            if exc.code.endswith("_UNAVAILABLE"):
                raise ScannerError("SCANNER_UNAVAILABLE", "Syft could not be executed on this host.") from exc
            raise
        duration_ms = int((time.monotonic() - started) * 1000)
        if cmd.returncode != 0:
            detail = (cmd.stderr or cmd.stdout or "").strip().splitlines()
            hint = detail[-1][:200] if detail else f"exit code {cmd.returncode}"
            raise ScannerError("SCANNER_FAILED", f"Syft exited with code {cmd.returncode}: {hint}")
        if not os.path.exists(output_file):
            raise ScannerError("SCANNER_INVALID_OUTPUT", "Syft did not produce a CycloneDX SBOM.")
        try:
            with open(output_file, "r", encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError) as exc:
            raise ScannerError("SCANNER_INVALID_OUTPUT", "Syft produced unreadable JSON output.") from exc
        if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
            raise ScannerError("SCANNER_INVALID_OUTPUT", "Syft output is not a CycloneDX document.")
        return document, {"exit_code": cmd.returncode, "duration_ms": duration_ms}

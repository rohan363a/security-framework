import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from port_scanner_pro.core.logger import logger_instance


try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - python-dotenv is in project requirements.
    load_dotenv = None


NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_FINDINGS_PER_SERVICE = 5
REQUEST_TIMEOUT_SECONDS = 12
REQUEST_DELAY_SECONDS = 0.7

LOCAL_ADVISORIES = [
    {
        "product": "apache",
        "version": "2.4.49",
        "id": "CVE-2021-41773",
        "severity": "CRITICAL",
        "score": 9.8,
        "description": (
            "Apache HTTP Server 2.4.49 is affected by a path traversal and file disclosure flaw. "
            "Under certain configurations, CGI scripts could also allow remote code execution."
        ),
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
    },
    {
        "product": "apache",
        "version": "2.4.50",
        "id": "CVE-2021-42013",
        "severity": "CRITICAL",
        "score": 9.8,
        "description": (
            "Apache HTTP Server 2.4.50 contains an incomplete fix for CVE-2021-41773, allowing "
            "path traversal and possible remote code execution under vulnerable configurations."
        ),
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
    },
    {
        "product": "apache",
        "version": "2.4.59",
        "id": "CVE-2024-38475",
        "severity": "HIGH",
        "score": 8.1,
        "description": (
            "Apache HTTP Server 2.4.59 and earlier can be affected by improper escaping in "
            "mod_rewrite, which may expose source code or allow code execution in unsafe rewrite configurations."
        ),
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-38475",
    },
    {
        "product": "apache",
        "version": "2.4.64",
        "id": "CVE-2025-54090",
        "severity": "MEDIUM",
        "score": 6.5,
        "description": (
            "Apache HTTP Server 2.4.64 has a 2025 CVE entry in NVD. Review vendor advisories "
            "and update to the fixed Apache httpd release when applicable."
        ),
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2025-54090",
    },
    {
        "product": "openssh",
        "version": "7.2",
        "id": "CVE-2016-6515",
        "severity": "HIGH",
        "score": 7.5,
        "description": (
            "OpenSSH 7.2p2 and earlier can be affected by a denial-of-service condition involving "
            "password authentication handling."
        ),
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2016-6515",
    },
    {
        "product": "openssh",
        "version": "9.7",
        "id": "CVE-2024-6387",
        "severity": "HIGH",
        "score": 8.1,
        "description": (
            "OpenSSH versions in the affected 8.5p1 through 9.7 range can be impacted by the "
            "regreSSHion signal-handler race condition in sshd."
        ),
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
    },
    {
        "product": "nginx",
        "version": "1.3.13",
        "id": "CVE-2013-2028",
        "severity": "HIGH",
        "score": 7.5,
        "description": (
            "nginx 1.3.13 is in the affected range for a chunked transfer encoding vulnerability "
            "that could allow denial of service or code execution in vulnerable deployments."
        ),
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2013-2028",
    },
    {
        "product": "nginx",
        "version": "1.26.2",
        "id": "CVE-2025-23419",
        "severity": "MEDIUM",
        "score": 6.5,
        "description": (
            "NGINX versions before the fixed release can be affected by a 2025 vulnerability "
            "tracked by NVD. Confirm module and deployment exposure, then apply vendor updates."
        ),
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2025-23419",
    },
]

if load_dotenv:
    load_dotenv(Path(__file__).resolve().parents[1] / ".env")


@dataclass
class CveLookupClient:
    """Small NVD API client for enriching detected services with CVE data."""

    api_key: str = ""
    last_request_time: float = 0.0

    @classmethod
    def from_environment(cls):
        return cls(api_key=os.environ.get("NVD_API_KEY", "").strip())

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    def find_for_service(self, service_info: dict[str, Any]) -> list[dict[str, Any]]:
        server = clean_product_name(service_info.get("server"))
        version = clean_version(service_info.get("version"))
        service = clean_product_name(service_info.get("service"))

        if not self.is_configured or not server or not version:
            return []

        query = f"{server} {version}"
        try:
            data = self._search(query)
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
            logger_instance.warning(f"NVD lookup failed for {server} {version}: {exc}")
            return []

        findings = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            finding = parse_nvd_cve(cve, service_info, query)
            if not finding:
                continue
            if not looks_relevant(finding, server, version, service):
                continue
            findings.append(finding)
            if len(findings) >= MAX_FINDINGS_PER_SERVICE:
                break
        return findings

    def _search(self, keyword: str) -> dict[str, Any]:
        elapsed = time.monotonic() - self.last_request_time
        if self.last_request_time and elapsed < REQUEST_DELAY_SECONDS:
            time.sleep(REQUEST_DELAY_SECONDS - elapsed)

        params = urlencode({"keywordSearch": keyword, "maxResults": MAX_FINDINGS_PER_SERVICE})
        request = Request(
            f"{NVD_CVE_API_URL}?{params}",
            headers={
                "apiKey": self.api_key,
                "User-Agent": "CSS-ClaraSecurityScanner/1.0",
            },
        )
        self.last_request_time = time.monotonic()
        with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))


def enrich_services_with_cves(open_port_details: list[dict[str, Any]]) -> list[dict[str, Any]]:
    client = CveLookupClient.from_environment()
    if not client.is_configured:
        logger_instance.info("NVD_API_KEY is not configured; using local CVE advisory fallback only.")

    all_findings = []
    cache: dict[str, list[dict[str, Any]]] = {}
    for service_info in open_port_details:
        server = clean_product_name(service_info.get("server"))
        version = clean_version(service_info.get("version"))
        if not server or not version:
            service_info["vulnerabilities"] = []
            continue

        cache_key = f"{server.lower()}:{version.lower()}"
        if cache_key not in cache:
            nvd_findings = client.find_for_service(service_info) if client.is_configured else []
            local_findings = local_advisories_for_service(service_info)
            cache[cache_key] = merge_findings(nvd_findings, local_findings)
        findings = [dict(item) for item in cache[cache_key]]
        service_info["vulnerabilities"] = findings
        all_findings.extend(findings)

    return deduplicate_findings(all_findings)


def parse_nvd_cve(cve: dict[str, Any], service_info: dict[str, Any], query: str) -> dict[str, Any] | None:
    cve_id = cve.get("id")
    if not cve_id:
        return None

    description = first_english_description(cve.get("descriptions", []))
    severity, score, vector = extract_severity(cve.get("metrics", {}))
    return {
        "id": cve_id,
        "severity": severity,
        "score": score,
        "vector": vector,
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "description": description,
        "reference_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "matched_query": query,
        "port": service_info.get("port"),
        "service": service_info.get("service") or "unknown",
        "server": service_info.get("server") or "Not disclosed",
        "version": service_info.get("version") or "Not disclosed",
        "recommendation": build_recommendation(service_info, severity),
    }


def first_english_description(descriptions: list[dict[str, Any]]) -> str:
    for item in descriptions:
        if item.get("lang") == "en" and item.get("value"):
            return compact_text(item["value"], 360)
    return "No English description was provided by NVD."


def extract_severity(metrics: dict[str, Any]) -> tuple[str, float, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        data = entries[0].get("cvssData", {})
        severity = entries[0].get("cvssData", {}).get("baseSeverity") or entries[0].get("baseSeverity")
        score = data.get("baseScore", 0.0)
        vector = data.get("vectorString", "")
        return str(severity or score_to_severity(score)).upper(), float(score or 0.0), vector
    return "UNKNOWN", 0.0, ""


def score_to_severity(score: float) -> str:
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def looks_relevant(finding: dict[str, Any], server: str, version: str, service: str) -> bool:
    text = " ".join(
        [
            finding.get("description", ""),
            finding.get("matched_query", ""),
            finding.get("server", ""),
            finding.get("service", ""),
        ]
    ).lower()
    server_tokens = [token for token in re.split(r"[^a-z0-9]+", server.lower()) if len(token) >= 3]
    if server_tokens and not any(token in text for token in server_tokens):
        return False
    if version.lower() in text:
        return True
    if service and service.lower() not in {"unknown", "not disclosed"} and service.lower() in text:
        return True
    return bool(server_tokens)


def build_recommendation(service_info: dict[str, Any], severity: str) -> str:
    product = service_info.get("server") or service_info.get("service") or "the affected service"
    version = service_info.get("version") or "the detected version"
    if severity in {"CRITICAL", "HIGH"}:
        return f"Upgrade or patch {product} {version} urgently and restrict access until remediated."
    if severity == "MEDIUM":
        return f"Review vendor advisories for {product} {version} and apply the recommended security update."
    return f"Validate whether {product} {version} is affected in your environment and keep it updated."


def local_advisories_for_service(service_info: dict[str, Any]) -> list[dict[str, Any]]:
    server = clean_product_name(service_info.get("server")).lower()
    version = clean_version(service_info.get("version")).lower()
    if not server or not version:
        return []

    findings = []
    for advisory in LOCAL_ADVISORIES:
        if advisory["product"] not in server:
            continue
        if advisory["version"] != version:
            continue
        findings.append(
            {
                "id": advisory["id"],
                "severity": advisory["severity"],
                "score": advisory["score"],
                "vector": "",
                "published": "",
                "last_modified": "",
                "description": advisory["description"],
                "reference_url": advisory["reference_url"],
                "matched_query": f"{server} {version}",
                "port": service_info.get("port"),
                "service": service_info.get("service") or "unknown",
                "server": service_info.get("server") or "Not disclosed",
                "version": service_info.get("version") or "Not disclosed",
                "recommendation": build_recommendation(service_info, advisory["severity"]),
            }
        )
    return findings


def merge_findings(nvd_findings: list[dict[str, Any]], local_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged = []
    seen = set()
    for finding in nvd_findings + local_findings:
        cve_id = finding.get("id")
        port = finding.get("port")
        key = (cve_id, port)
        if key in seen:
            continue
        seen.add(key)
        merged.append(finding)
    return merged[:MAX_FINDINGS_PER_SERVICE]


def clean_product_name(value: Any) -> str:
    value = str(value or "").strip()
    if not value or value.lower() in {"unknown", "not disclosed", "none"}:
        return ""
    return re.sub(r"[^A-Za-z0-9._+-]+", " ", value).strip()


def clean_version(value: Any) -> str:
    value = str(value or "").strip()
    if not value or value.lower() in {"unknown", "not disclosed", "none"}:
        return ""
    match = re.search(r"\d+(?:\.\d+)+(?:[-+._A-Za-z0-9]*)?", value)
    return match.group(0) if match else value


def compact_text(value: str, limit: int) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    unique = []
    for finding in findings:
        cve_id = finding.get("id")
        port = finding.get("port")
        key = (cve_id, port)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique

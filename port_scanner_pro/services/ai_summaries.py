import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from port_scanner_pro.core.logger import logger_instance


OPENAI_RESPONSES_URL = "https://api.openai.com/v1/responses"
OPENAI_MODEL = os.environ.get("OPENAI_SUMMARY_MODEL", "gpt-4o-mini")
REQUEST_TIMEOUT_SECONDS = 20


def add_friendly_summaries(cve_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach non-technical summaries to CVE findings without changing source data."""
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    for finding in cve_findings:
        if finding.get("friendly_summary"):
            continue
        finding["friendly_summary"] = (
            generate_openai_summary(finding, api_key)
            if api_key
            else fallback_summary(finding)
        )
    return cve_findings


def generate_openai_summary(finding: dict[str, Any], api_key: str) -> str:
    prompt = build_prompt(finding)
    payload = {
        "model": OPENAI_MODEL,
        "instructions": (
            "You explain cybersecurity findings to non-technical users. "
            "Use only the CVE details provided by the application. "
            "Do not add exploit steps, attack instructions, or unsupported claims. "
            "Return one concise paragraph under 70 words. "
            "Do not repeat the remediation sentence verbatim."
        ),
        "input": prompt,
        "max_output_tokens": 160,
        "temperature": 0.2,
        "store": False,
    }
    request = Request(
        OPENAI_RESPONSES_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "CSS-ClaraSecurityScanner/1.0",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            data = json.loads(response.read().decode("utf-8"))
        text = extract_response_text(data)
        return text or fallback_summary(finding)
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        logger_instance.warning(f"OpenAI summary failed for {finding.get('id', 'CVE')}: {exc}")
        return fallback_summary(finding)


def build_prompt(finding: dict[str, Any]) -> str:
    return "\n".join(
        [
            f"CVE ID: {finding.get('id', 'Unknown')}",
            f"Severity: {finding.get('severity', 'Unknown')} {finding.get('score', '')}",
            f"Detected service: {finding.get('server', 'Unknown')} {finding.get('version', '')}",
            f"Port: {finding.get('port', 'Unknown')}",
            f"Technical description: {finding.get('description', '')}",
            f"Technical recommendation: {finding.get('recommendation', '')}",
            "",
            "Write a simple user-friendly summary that explains what this means, why it matters, and what to do next.",
        ]
    )


def extract_response_text(data: dict[str, Any]) -> str:
    if data.get("output_text"):
        return clean_text(data["output_text"])

    parts = []
    for item in data.get("output", []):
        if item.get("type") != "message":
            continue
        for content in item.get("content", []):
            if content.get("type") in {"output_text", "text"} and content.get("text"):
                parts.append(content["text"])
    return clean_text(" ".join(parts))


def fallback_summary(finding: dict[str, Any]) -> str:
    product = " ".join(
        part
        for part in [str(finding.get("server") or "").strip(), str(finding.get("version") or "").strip()]
        if part and part.lower() != "not disclosed"
    ).strip() or "this service"
    severity = str(finding.get("severity") or "UNKNOWN").title()
    cve_id = finding.get("id") or "This CVE"
    recommendation = finding.get("recommendation") or "Apply the vendor security update and restrict access if needed."
    return (
        f"{cve_id} is a {severity} security issue affecting {product}. "
        f"It may increase the risk to the service running on port {finding.get('port', 'unknown')} if left unpatched. "
        f"Review and remediate this service as a priority."
    )


def clean_text(value: str) -> str:
    text = " ".join(str(value).split())
    return text[:700].strip()

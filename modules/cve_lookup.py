import time
from typing import Optional

import requests
from pydantic import BaseModel

from core.config import config
from modules.nmap_scan import NmapResult

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_SERVICE = 5
# With API key: 50 req/30s; without: 5 req/30s
REQUEST_DELAY = 0.2 if config.nvd_api_key else 0.7
TIMEOUT = 15


class CVE(BaseModel):
    cve_id: str
    description: str
    cvss_score: Optional[float]
    severity: str
    published: str
    url: str


class ServiceCVEs(BaseModel):
    port: int
    service: str
    product: str
    version: str
    cves: list[CVE]


class CVELookupResult(BaseModel):
    target: str
    services_checked: int
    total_cves: int
    service_cves: list[ServiceCVEs]


def _query_nvd(keyword: str) -> list[dict]:
    try:
        headers = {}
        if config.nvd_api_key:
            headers["apiKey"] = config.nvd_api_key
        resp = requests.get(
            NVD_API_URL,
            params={"keywordSearch": keyword, "resultsPerPage": RESULTS_PER_SERVICE},
            headers=headers,
            timeout=TIMEOUT,
        )
        if resp.status_code == 200:
            return resp.json().get("vulnerabilities", [])
    except Exception:
        pass
    return []


def _parse_cve(vuln: dict) -> CVE:
    cve = vuln["cve"]
    cve_id = cve["id"]

    descriptions = cve.get("descriptions", [])
    description = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description.")
    if len(description) > 250:
        description = description[:247] + "..."

    metrics = cve.get("metrics", {})
    cvss_score: Optional[float] = None
    severity = "UNKNOWN"

    if "cvssMetricV31" in metrics:
        d = metrics["cvssMetricV31"][0]["cvssData"]
        cvss_score = d.get("baseScore")
        severity = d.get("baseSeverity", "UNKNOWN")
    elif "cvssMetricV30" in metrics:
        d = metrics["cvssMetricV30"][0]["cvssData"]
        cvss_score = d.get("baseScore")
        severity = d.get("baseSeverity", "UNKNOWN")
    elif "cvssMetricV2" in metrics:
        m = metrics["cvssMetricV2"][0]
        cvss_score = m["cvssData"].get("baseScore")
        severity = m.get("baseSeverity", "UNKNOWN")

    published = cve.get("published", "")[:10]

    return CVE(
        cve_id=cve_id,
        description=description,
        cvss_score=cvss_score,
        severity=severity,
        published=published,
        url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    )


def run_cve_lookup(nmap_result: NmapResult) -> CVELookupResult:
    service_cves: list[ServiceCVEs] = []
    checked = 0

    for host in nmap_result.hosts:
        for svc in host.services:
            if not svc.product:
                continue

            keyword = svc.product
            if svc.version:
                keyword += f" {svc.version.split()[0]}"

            vulns = _query_nvd(keyword)
            time.sleep(REQUEST_DELAY)

            cves = [_parse_cve(v) for v in vulns]
            checked += 1

            if cves:
                service_cves.append(ServiceCVEs(
                    port=svc.port,
                    service=svc.service,
                    product=svc.product,
                    version=svc.version,
                    cves=cves,
                ))

    total = sum(len(s.cves) for s in service_cves)

    return CVELookupResult(
        target=nmap_result.target,
        services_checked=checked,
        total_cves=total,
        service_cves=service_cves,
    )

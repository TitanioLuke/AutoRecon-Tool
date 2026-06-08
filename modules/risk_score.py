from typing import Optional

from pydantic import BaseModel

from modules.cve_lookup import CVELookupResult
from modules.nmap_scan import NmapResult

DANGEROUS_SERVICES = {"telnet", "rsh", "rlogin", "rexec", "finger", "ftp", "tftp", "snmp"}

SEVERITY_WEIGHTS = {
    "CRITICAL": 2.0,
    "HIGH":     1.0,
    "MEDIUM":   0.4,
    "LOW":      0.1,
    "UNKNOWN":  0.2,
}


class RiskScore(BaseModel):
    score: float          # 0.0 – 10.0
    level: str            # LOW / MEDIUM / HIGH / CRITICAL
    factors: list[str]
    open_ports: int
    total_cves: int
    critical_cves: int
    high_cves: int


def _level(score: float) -> str:
    if score >= 8.0:
        return "CRITICAL"
    if score >= 6.0:
        return "HIGH"
    if score >= 3.0:
        return "MEDIUM"
    return "LOW"


def calculate_risk(
    nmap_result: Optional[NmapResult],
    cve_result: Optional[CVELookupResult],
) -> RiskScore:
    score = 0.0
    factors: list[str] = []

    open_ports = 0
    total_cves = 0
    critical_cves = 0
    high_cves = 0

    if nmap_result:
        for host in nmap_result.hosts:
            open_ports += len(host.services)

            for svc in host.services:
                if svc.service.lower() in DANGEROUS_SERVICES:
                    score += 1.5
                    factors.append(f"Unencrypted/dangerous service on port {svc.port}: {svc.service}")

                if svc.service.lower() == "http":
                    score += 0.3
                    factors.append(f"HTTP (unencrypted web) on port {svc.port}")

        port_score = min(open_ports * 0.3, 2.0)
        score += port_score
        if open_ports:
            factors.append(f"{open_ports} open port(s) found (+{port_score:.1f})")

    if cve_result:
        total_cves = cve_result.total_cves

        for sc in cve_result.service_cves:
            for cve in sc.cves:
                sev = cve.severity.upper()
                weight = SEVERITY_WEIGHTS.get(sev, 0.2)
                score += weight
                if sev == "CRITICAL":
                    critical_cves += 1
                elif sev == "HIGH":
                    high_cves += 1

        if total_cves:
            factors.append(f"{total_cves} CVE(s) found — {critical_cves} CRITICAL, {high_cves} HIGH")

    score = round(min(score, 10.0), 1)

    if score == 0.0:
        factors.append("No significant risk factors identified.")

    return RiskScore(
        score=score,
        level=_level(score),
        factors=factors,
        open_ports=open_ports,
        total_cves=total_cves,
        critical_cves=critical_cves,
        high_cves=high_cves,
    )

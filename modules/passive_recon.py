import ipaddress
from datetime import datetime
from typing import Optional

import dns.resolver
import dns.reversename
import whois
from pydantic import BaseModel

from core.target import TargetInfo

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "smtp", "pop", "imap",
    "vpn", "remote", "webmail", "admin", "blog",
    "dev", "api", "cdn", "ns1", "ns2", "mx",
    "portal", "test", "staging",
]


class DnsRecords(BaseModel):
    a: list[str]
    mx: list[str]
    ns: list[str]
    txt: list[str]
    ptr: Optional[str]


class WhoisInfo(BaseModel):
    registrar: Optional[str]
    creation_date: Optional[str]
    expiration_date: Optional[str]
    name_servers: list[str]
    country: Optional[str]
    org: Optional[str]


class PassiveReconResult(BaseModel):
    target: str
    dns: Optional[DnsRecords]
    whois_info: Optional[WhoisInfo]
    subdomains: list[str]


def _query(resolver: dns.resolver.Resolver, hostname: str, record_type: str) -> list[str]:
    try:
        answers = resolver.resolve(hostname, record_type, lifetime=5)
        if record_type == "MX":
            return [str(r.exchange).rstrip(".") for r in answers]
        if record_type == "NS":
            return [str(r.target).rstrip(".") for r in answers]
        return [str(r) for r in answers]
    except Exception:
        return []


def _reverse_dns(ip: str) -> Optional[str]:
    try:
        rev = dns.reversename.from_address(ip)
        answers = dns.resolver.resolve(rev, "PTR", lifetime=5)
        return str(answers[0]).rstrip(".")
    except Exception:
        return None


def _format_date(value) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d")
    return str(value)


def _get_whois(hostname: str) -> Optional[WhoisInfo]:
    try:
        w = whois.whois(hostname)
        ns = w.name_servers or []
        if isinstance(ns, str):
            ns = [ns]
        ns = [n.lower() for n in ns if n]

        return WhoisInfo(
            registrar=w.registrar,
            creation_date=_format_date(w.creation_date),
            expiration_date=_format_date(w.expiration_date),
            name_servers=ns,
            country=w.country,
            org=w.org,
        )
    except Exception:
        return None


def _find_subdomains(hostname: str, resolver: dns.resolver.Resolver) -> list[str]:
    found = []
    for sub in COMMON_SUBDOMAINS:
        fqdn = f"{sub}.{hostname}"
        try:
            resolver.resolve(fqdn, "A", lifetime=3)
            found.append(fqdn)
        except Exception:
            pass
    return found


def run_passive_recon(target_info: TargetInfo) -> PassiveReconResult:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    hostname = target_info.hostname

    # IP target — only reverse DNS makes sense
    if target_info.is_ip:
        ptr = _reverse_dns(hostname)
        dns_records = DnsRecords(a=[hostname], mx=[], ns=[], txt=[], ptr=ptr)
        return PassiveReconResult(
            target=hostname,
            dns=dns_records,
            whois_info=None,
            subdomains=[],
        )

    # Domain target — full passive recon
    a_records = _query(resolver, hostname, "A")
    mx_records = _query(resolver, hostname, "MX")
    ns_records = _query(resolver, hostname, "NS")
    txt_records = _query(resolver, hostname, "TXT")

    ptr = _reverse_dns(a_records[0]) if a_records else None

    dns_records = DnsRecords(
        a=a_records,
        mx=mx_records,
        ns=ns_records,
        txt=txt_records,
        ptr=ptr,
    )

    whois_info = _get_whois(hostname)
    subdomains = _find_subdomains(hostname, resolver)

    return PassiveReconResult(
        target=hostname,
        dns=dns_records,
        whois_info=whois_info,
        subdomains=subdomains,
    )

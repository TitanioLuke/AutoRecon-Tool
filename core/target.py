import ipaddress
import re
from typing import Optional
from urllib.parse import urlparse

from pydantic import BaseModel


DOMAIN_REGEX = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
)


class TargetInfo(BaseModel):
    original_target: str
    normalized_target: str
    target_type: str
    is_ip: bool
    is_private: bool
    is_public: bool
    is_domain: bool
    is_url: bool
    scheme: Optional[str]
    hostname: str
    active_scan_allowed: bool
    passive_recon_recommended: bool
    notes: list[str]


def validate_target(target: str) -> TargetInfo:
    target = target.strip()

    parsed = urlparse(target)
    is_url = parsed.scheme in ("http", "https") and bool(parsed.netloc)

    if is_url:
        hostname = parsed.hostname or ""
        scheme = parsed.scheme
    else:
        hostname = target
        scheme = None

    # Try to parse as IP address
    try:
        ip = ipaddress.ip_address(hostname)

        is_private = ip.is_private
        is_public = ip.is_global

        if is_private:
            return TargetInfo(
                original_target=target,
                normalized_target=hostname,
                target_type="private_ip",
                is_ip=True,
                is_private=True,
                is_public=False,
                is_domain=False,
                is_url=is_url,
                scheme=scheme,
                hostname=hostname,
                active_scan_allowed=True,
                passive_recon_recommended=False,
                notes=["Target is a private IP address. Passive OSINT will be limited."],
            )
        else:
            return TargetInfo(
                original_target=target,
                normalized_target=hostname,
                target_type="public_ip",
                is_ip=True,
                is_private=False,
                is_public=True,
                is_domain=False,
                is_url=is_url,
                scheme=scheme,
                hostname=hostname,
                active_scan_allowed=False,
                passive_recon_recommended=True,
                notes=[
                    "Target is a public IP address.",
                    "Active scanning against public targets requires explicit authorization.",
                    "Use --passive-only for safe reconnaissance.",
                ],
            )
    except ValueError:
        pass

    # Try to validate as domain
    if DOMAIN_REGEX.match(hostname):
        return TargetInfo(
            original_target=target,
            normalized_target=hostname,
            target_type="domain",
            is_ip=False,
            is_private=False,
            is_public=True,
            is_domain=True,
            is_url=is_url,
            scheme=scheme,
            hostname=hostname,
            active_scan_allowed=False,
            passive_recon_recommended=True,
            notes=["Target is a public domain. Passive reconnaissance is recommended."],
        )

    raise ValueError(target)

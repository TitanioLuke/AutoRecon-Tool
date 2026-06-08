from typing import Optional

import requests
from pydantic import BaseModel
from requests.exceptions import RequestException

from core.target import TargetInfo

TIMEOUT = 8

COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.htaccess", "/.htpasswd",
    "/admin", "/admin/", "/administrator", "/administrator/",
    "/login", "/login.php", "/wp-login.php", "/wp-admin",
    "/phpmyadmin", "/phpmyadmin/", "/pma",
    "/config.php", "/config.php.bak", "/wp-config.php.bak",
    "/.env", "/.git/HEAD", "/backup", "/backup.zip", "/backup.tar.gz",
    "/api", "/api/v1", "/api/v2",
    "/swagger", "/swagger-ui.html", "/docs", "/redoc",
    "/console", "/manager", "/server-status", "/server-info",
    "/index.php", "/index.html", "/test.php",
    "/upload", "/uploads", "/files", "/static",
    "/cgi-bin/", "/shell.php", "/cmd.php",
]

INTERESTING_STATUS = {200, 201, 301, 302, 401, 403}


class DirResult(BaseModel):
    path: str
    status_code: int
    size: int
    redirect_to: Optional[str]


class DirEnumResult(BaseModel):
    target: str
    base_url: str
    found: list[DirResult]
    checked: int


def _build_base_url(target_info: TargetInfo) -> str:
    if target_info.is_url:
        return f"{target_info.scheme}://{target_info.hostname}"
    if target_info.is_domain:
        return f"http://{target_info.hostname}"
    return f"http://{target_info.hostname}"


def run_dir_enum(target_info: TargetInfo) -> DirEnumResult:
    base_url = _build_base_url(target_info)
    session = requests.Session()
    session.headers.update({"User-Agent": "AutoRecon SEGRED/1.0"})

    found: list[DirResult] = []

    for path in COMMON_PATHS:
        url = base_url + path
        try:
            resp = session.get(url, timeout=TIMEOUT, allow_redirects=False)
            if resp.status_code in INTERESTING_STATUS:
                redirect_to = resp.headers.get("Location") if resp.status_code in {301, 302} else None
                found.append(DirResult(
                    path=path,
                    status_code=resp.status_code,
                    size=len(resp.content),
                    redirect_to=redirect_to,
                ))
        except RequestException:
            continue

    return DirEnumResult(
        target=target_info.hostname,
        base_url=base_url,
        found=found,
        checked=len(COMMON_PATHS),
    )

from typing import Optional

import requests
from bs4 import BeautifulSoup
from pydantic import BaseModel
from requests.exceptions import RequestException

from core.target import TargetInfo

TIMEOUT = 10

HEADER_PATTERNS = [
    ("Server",         "Apache",         "Apache HTTP Server"),
    ("Server",         "nginx",          "Nginx"),
    ("Server",         "Microsoft-IIS",  "IIS"),
    ("Server",         "LiteSpeed",      "LiteSpeed"),
    ("X-Powered-By",   "PHP",            "PHP"),
    ("X-Powered-By",   "ASP.NET",        "ASP.NET"),
    ("X-Powered-By",   "Express",        "Express.js"),
    ("X-Powered-By",   "Next.js",        "Next.js"),
    ("X-Drupal-Cache", "",               "Drupal"),
]

COOKIE_PATTERNS = [
    ("PHPSESSID",           "PHP"),
    ("JSESSIONID",          "Java / Tomcat"),
    ("ASP.NET_SessionId",   "ASP.NET"),
    ("laravel_session",     "Laravel"),
    ("ci_session",          "CodeIgniter"),
    ("wordpress_logged_in", "WordPress"),
]

HTML_PATTERNS = [
    ("/wp-content/",        "WordPress"),
    ("/wp-includes/",       "WordPress"),
    ("Powered by WordPress","WordPress"),
    ("/sites/default/files","Drupal"),
    ("Joomla!",             "Joomla"),
    ("PrestaShop",          "PrestaShop"),
    ("Shopify",             "Shopify"),
    ("data-drupal",         "Drupal"),
    ("ng-version",          "Angular"),
    ("__vue",               "Vue.js"),
]


class WebTechnology(BaseModel):
    name: str
    version: Optional[str]
    evidence: str


class WebDetectResult(BaseModel):
    target: str
    url: str
    status_code: int
    server: Optional[str]
    title: Optional[str]
    redirect_url: Optional[str]
    headers: dict[str, str]
    technologies: list[WebTechnology]


def _deduplicate(techs: list[WebTechnology]) -> list[WebTechnology]:
    seen: set[str] = set()
    result = []
    for t in techs:
        if t.name not in seen:
            seen.add(t.name)
            result.append(t)
    return result


def _try_url(url: str) -> Optional[requests.Response]:
    try:
        return requests.get(
            url, timeout=TIMEOUT, allow_redirects=True,
            headers={"User-Agent": "AutoRecon SEGRED/1.0"},
        )
    except RequestException:
        return None


def _build_url(target_info: TargetInfo) -> str:
    if target_info.is_url:
        return f"{target_info.scheme}://{target_info.hostname}"
    if target_info.is_domain:
        return f"https://{target_info.hostname}"
    return f"http://{target_info.hostname}"


def run_web_detect(target_info: TargetInfo) -> Optional[WebDetectResult]:
    url = _build_url(target_info)

    response = _try_url(url)
    if response is None and url.startswith("https://"):
        url = url.replace("https://", "http://")
        response = _try_url(url)

    if response is None:
        return None

    headers = dict(response.headers)
    techs: list[WebTechnology] = []

    for header, pattern, name in HEADER_PATTERNS:
        value = headers.get(header, "")
        if not value:
            continue
        if pattern == "" or pattern.lower() in value.lower():
            techs.append(WebTechnology(name=name, version=None, evidence=f"{header}: {value}"))

    for cookie_name, tech_name in COOKIE_PATTERNS:
        if any(cookie_name.lower() == k.lower() for k in response.cookies.keys()):
            techs.append(WebTechnology(name=tech_name, version=None, evidence=f"Cookie: {cookie_name}"))

    html = response.text
    soup = BeautifulSoup(html, "lxml")

    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True) if title_tag else None

    meta_gen = soup.find("meta", attrs={"name": "generator"})
    if meta_gen and meta_gen.get("content"):
        techs.append(WebTechnology(
            name=str(meta_gen["content"]), version=None, evidence="meta[name=generator]"
        ))

    for pattern, name in HTML_PATTERNS:
        if pattern.lower() in html.lower():
            techs.append(WebTechnology(name=name, version=None, evidence=f"HTML: {pattern}"))

    final_url = str(response.url)
    redirect_url = final_url if final_url != url else None

    return WebDetectResult(
        target=target_info.hostname,
        url=url,
        status_code=response.status_code,
        server=headers.get("Server"),
        title=title,
        redirect_url=redirect_url,
        headers=headers,
        technologies=_deduplicate(techs),
    )

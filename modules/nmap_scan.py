import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Optional

from pydantic import BaseModel

from core.target import TargetInfo


class NmapService(BaseModel):
    port: int
    protocol: str
    state: str
    service: str
    product: str
    version: str
    extrainfo: str


class NmapHost(BaseModel):
    address: str
    hostname: Optional[str]
    state: str
    os_match: Optional[str]
    services: list[NmapService]


class NmapResult(BaseModel):
    target: str
    scan_profile: str
    command: str
    scan_time: str
    xml_path: str
    json_path: str
    hosts: list[NmapHost]


def _build_command(hostname: str, profile: str, xml_path: str) -> list[str]:
    base = ["nmap", "-oX", xml_path]
    if profile == "fast":
        return base + ["-sV", "--top-ports", "100", hostname]
    elif profile == "full":
        return base + ["-sV", "-sC", "-O", "-p-", hostname]
    else:
        return base + ["-sV", "-T4", hostname]


def _parse_xml(xml_path: str) -> list[NmapHost]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    hosts = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.get("state", "unknown") if status_el is not None else "unknown"

        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address")
        address = addr_el.get("addr", "") if addr_el is not None else ""

        hostname = None
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None:
                hostname = hn_el.get("name")

        os_match = None
        os_el = host_el.find("os")
        if os_el is not None:
            osmatch_el = os_el.find("osmatch")
            if osmatch_el is not None:
                os_match = osmatch_el.get("name")

        services = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_p = port_el.find("state")
                port_state = state_p.get("state", "") if state_p is not None else ""
                if port_state != "open":
                    continue

                svc_el = port_el.find("service")
                services.append(NmapService(
                    port=int(port_el.get("portid", 0)),
                    protocol=port_el.get("protocol", "tcp"),
                    state=port_state,
                    service=svc_el.get("name", "") if svc_el is not None else "",
                    product=svc_el.get("product", "") if svc_el is not None else "",
                    version=svc_el.get("version", "") if svc_el is not None else "",
                    extrainfo=svc_el.get("extrainfo", "") if svc_el is not None else "",
                ))

        hosts.append(NmapHost(
            address=address,
            hostname=hostname,
            state=state,
            os_match=os_match,
            services=services,
        ))

    return hosts


def run_nmap_scan(
    target_info: TargetInfo,
    profile: str = "normal",
    scans_dir: str = "data/scans",
    json_dir: str = "data/json",
) -> NmapResult:
    if not shutil.which("nmap"):
        raise EnvironmentError("nmap is not installed or not in PATH.")

    Path(scans_dir).mkdir(parents=True, exist_ok=True)
    Path(json_dir).mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = target_info.hostname.replace(".", "_").replace(":", "_")
    xml_path = str(Path(scans_dir) / f"nmap_{safe_target}_{timestamp}.xml")
    json_path = str(Path(json_dir) / f"nmap_{safe_target}_{timestamp}.json")

    cmd = _build_command(target_info.hostname, profile, xml_path)

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"nmap exited with error:\n{proc.stderr.strip()}")

    hosts = _parse_xml(xml_path)

    nmap_result = NmapResult(
        target=target_info.hostname,
        scan_profile=profile,
        command=" ".join(cmd),
        scan_time=timestamp,
        xml_path=xml_path,
        json_path=json_path,
        hosts=hosts,
    )

    with open(json_path, "w") as f:
        json.dump(nmap_result.model_dump(), f, indent=2)

    return nmap_result

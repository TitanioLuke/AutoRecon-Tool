import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader

from core.target import TargetInfo
from modules.cve_lookup import CVELookupResult
from modules.dir_enum import DirEnumResult
from modules.nmap_scan import NmapResult
from modules.passive_recon import PassiveReconResult
from modules.risk_score import RiskScore
from modules.web_detect import WebDetectResult

TEMPLATE_DIR = Path(__file__).parent.parent / "reports" / "templates"
TEMPLATE_NAME = "report.html.j2"


def generate_report(
    target_info: TargetInfo,
    nmap_result: Optional[NmapResult] = None,
    passive_result: Optional[PassiveReconResult] = None,
    web_result: Optional[WebDetectResult] = None,
    dir_result: Optional[DirEnumResult] = None,
    cve_result: Optional[CVELookupResult] = None,
    risk_result: Optional[RiskScore] = None,
    output_dir: str = "reports/output",
    open_browser: bool = True,
) -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = target_info.hostname.replace(".", "_").replace(":", "_")
    report_path = str(Path(output_dir) / f"report_{safe_target}_{timestamp}.html")

    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)))
    template = env.get_template(TEMPLATE_NAME)

    html = template.render(
        target=target_info.model_dump(),
        nmap=nmap_result.model_dump() if nmap_result else None,
        passive=passive_result.model_dump() if passive_result else None,
        web=web_result.model_dump() if web_result else None,
        dir=dir_result.model_dump() if dir_result else None,
        cve=cve_result.model_dump() if cve_result else None,
        risk=risk_result.model_dump() if risk_result else None,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(html)

    if open_browser:
        webbrowser.open(f"file://{Path(report_path).resolve()}")

    return report_path

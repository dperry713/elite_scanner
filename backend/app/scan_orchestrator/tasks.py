import time
from datetime import datetime
from sqlmodel import Session, select
from app.celery_app import celery
from app.db import engine
from app.scan_orchestrator.models import ScanResult, Vulnerability
from app.risk_engine.models import Asset
from app.risk_engine.services import recalculate_asset_risk

@celery.task(name="app.scan_orchestrator.tasks.run_scan_task")
def run_scan_task(scan_result_id: int, asset_id: int):
    """
    Simulates a vulnerability scan asynchronously:
    1. Runs Nmap, Semgrep, or ZAP check depending on scanner type.
    2. Identifies vulnerabilities.
    3. Normalizes and deduplicates vulnerabilities by CVE ID.
    4. Triggers asset risk calculations.
    """
    with Session(engine) as db:
        scan = db.get(ScanResult, scan_result_id)
        asset = db.get(Asset, asset_id)
        if not scan or not asset:
            return
            
        try:
            # Simulate processing delay
            time.sleep(2)
            
            # Mock data based on scanner type
            findings = []
            if scan.scanner_type == "Semgrep":
                findings = [
                    {
                        "cve_id": "CVE-2023-50164",
                        "title": "Apache Struts Path Traversal and RCE",
                        "description": "An attacker can manipulate file upload parameters to enable path traversal and achieve remote code execution.",
                        "cvss_score": 9.8,
                        "severity": "Critical"
                    },
                    {
                        "cve_id": "CVE-2022-22965",
                        "title": "Spring4Shell: Spring Framework RCE",
                        "description": "A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution via class loader manipulation.",
                        "cvss_score": 9.8,
                        "severity": "Critical"
                    }
                ]
            elif scan.scanner_type == "ZAP":
                findings = [
                    {
                        "cve_id": "CWE-79",
                        "title": "Reflected Cross-Site Scripting (XSS)",
                        "description": "The application fails to sanitize input in the search query parameter, leading to execution of arbitrary client-side script.",
                        "cvss_score": 6.1,
                        "severity": "Medium"
                    },
                    {
                        "cve_id": "CWE-89",
                        "title": "SQL Injection in Login Endpoint",
                        "description": "SQL Injection vulnerability exists in the username parameter of the login endpoint, allowing authentication bypass.",
                        "cvss_score": 8.8,
                        "severity": "High"
                    }
                ]
            elif scan.scanner_type == "Nmap":
                findings = [
                    {
                        "cve_id": "CVE-2020-0796",
                        "title": "SMBv3 Remote Code Execution (SMBGhost)",
                        "description": "A remote code execution vulnerability exists in the way that the Microsoft Server Message Block 3.1.1 (SMBv3) protocol handles certain requests.",
                        "cvss_score": 10.0,
                        "severity": "Critical"
                    }
                ]
                
            vulns_found = 0
            for item in findings:
                # Deduplication logic: Check if vulnerability exists for this asset
                statement = select(Vulnerability).where(
                    Vulnerability.asset_id == asset_id,
                    Vulnerability.cve_id == item["cve_id"]
                )
                vuln = db.exec(statement).first()
                
                if vuln:
                    # If it was mitigated, reopen it since it is found again
                    if vuln.status == "Mitigated":
                        vuln.status = "Open"
                        vuln.remediated_at = None
                    vuln.first_seen = datetime.utcnow()
                else:
                    vuln = Vulnerability(
                        cve_id=item["cve_id"],
                        title=item["title"],
                        description=item["description"],
                        cvss_score=item["cvss_score"],
                        severity=item["severity"],
                        status="Open",
                        asset_id=asset_id
                    )
                    db.add(vuln)
                vulns_found += 1
                
            scan.status = "Completed"
            scan.completed_at = datetime.utcnow()
            scan.raw_output = {"findings": findings}
            scan.vulnerabilities_found = vulns_found
            db.add(scan)
            db.commit()
            
            # Recalculate Risk Score
            recalculate_asset_risk(db, asset_id)
            
        except Exception as e:
            scan.status = "Failed"
            scan.completed_at = datetime.utcnow()
            scan.raw_output = {"error": str(e)}
            db.add(scan)
            db.commit()

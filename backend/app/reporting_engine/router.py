from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse
from sqlmodel import Session, select, desc
from typing import Dict, Any, List

from app.db import get_session
from app.auth.dependencies import PermissionChecker
from app.compliance_engine.models import ComplianceControl
from app.scan_orchestrator.models import Vulnerability, ScanResult
from app.audit_engine.models import AuditFinding, IAMIdentity, LogEntry
from app.risk_engine.models import Asset, RiskScore
from app.reporting_engine.services import generate_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Reporting & GRC Advisory Engine"])

require_auditor = PermissionChecker(required_permissions=["read:compliance"])

@router.get("/dashboard", response_model=Dict[str, Any], dependencies=[Depends(require_auditor)])
def get_dashboard_summary(db: Session = Depends(get_session)):
    """
    Returns aggregated security metrics, compliance percentages, vulnerability
    breakdowns, and risk postures for the frontend dashboard visuals.
    """
    assets = db.exec(select(Asset)).all()
    vulns = db.exec(select(Vulnerability).where(Vulnerability.status == "Open")).all()
    controls = db.exec(select(ComplianceControl)).all()
    findings = db.exec(select(AuditFinding).where(AuditFinding.status == "Open")).all()
    scans = db.exec(select(ScanResult).order_by(desc(ScanResult.started_at)).limit(5)).all()

    # Compliance Rating
    total_controls = len(controls)
    compliant_controls = sum(1 for c in controls if c.status == "Compliant")
    compliance_percentage = round((compliant_controls / total_controls * 100), 1) if total_controls > 0 else 0.0

    # Severity distribution
    vuln_severity = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for v in vulns:
        if v.severity in vuln_severity:
            vuln_severity[v.severity] += 1

    # Asset Risk Postures
    asset_postures = []
    for asset in assets:
        # Get latest risk score
        latest_score = db.exec(
            select(RiskScore)
            .where(RiskScore.asset_id == asset.id)
            .order_by(desc(RiskScore.calculated_at))
            .limit(1)
        ).first()
        
        asset_postures.append({
            "id": asset.id,
            "name": asset.name,
            "type": asset.type,
            "criticality": asset.criticality,
            "risk_score": latest_score.score if latest_score else 0.0
        })

    # SIEM correlation info
    anomalous_logs_count = db.exec(
        select(LogEntry).where(LogEntry.is_anomaly == True)
    ).all()

    # Generate Advisory Engine recommendations
    recommendations = []
    if compliance_percentage < 100:
        recommendations.append({
            "priority": "High",
            "category": "Compliance",
            "message": f"Complete remaining PCI DSS v4 controls ({compliant_controls}/{total_controls} compliant). Run automated evaluations."
        })
    if vuln_severity["Critical"] > 0:
        recommendations.append({
            "priority": "Critical",
            "category": "Vulnerability",
            "message": f"Resolve the {vuln_severity['Critical']} Critical severity vulnerabilities active on infrastructure."
        })
    if len(findings) > 0:
        recommendations.append({
            "priority": "High",
            "category": "IAM",
            "message": f"Dormant user accounts or toxic role configurations detected. Revoke credentials immediately."
        })
    if len(recommendations) == 0:
        recommendations.append({
            "priority": "Low",
            "category": "General",
            "message": "All controls compliant. Run scheduled weekly scan operations to maintain integrity."
        })

    return {
        "stats": {
            "total_assets": len(assets),
            "open_vulnerabilities": len(vulns),
            "compliance_percentage": compliance_percentage,
            "active_findings": len(findings),
            "siem_anomalies": len(anomalous_logs_count)
        },
        "vulnerability_distribution": vuln_severity,
        "asset_postures": sorted(asset_postures, key=lambda x: x["risk_score"], reverse=True),
        "recent_scans": [
            {
                "id": s.id,
                "scanner_type": s.scanner_type,
                "status": s.status,
                "completed_at": s.completed_at,
                "vulnerabilities_found": s.vulnerabilities_found
            } for s in scans
        ],
        "security_advisories": recommendations
    }

@router.get("/pdf", dependencies=[Depends(require_auditor)])
def download_executive_pdf_report(db: Session = Depends(get_session)):
    pdf_buffer = generate_pdf_report(db)
    filename = f"elite_scanner_exec_report_{datetime.now(timezone.utc).strftime('%Y%m%d')}.pdf"
    
    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

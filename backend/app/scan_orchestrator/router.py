from fastapi import APIRouter, Depends, HTTPException, status
from sqlmodel import Session, select
from typing import List, Optional
from datetime import datetime

from app.db import get_session
from app.auth.dependencies import PermissionChecker
from app.scan_orchestrator.models import Vulnerability, ScanResult
from app.risk_engine.models import Asset, RiskScore
from app.risk_engine.services import recalculate_asset_risk
from app.scan_orchestrator.tasks import run_scan_task

router = APIRouter(prefix="/api/scans", tags=["Vulnerability Scanner Orchestrator"])

require_engineer = PermissionChecker(required_permissions=["run:scans"])
require_auditor = PermissionChecker(required_permissions=["read:vulnerabilities"])

@router.get("/assets", response_model=List[Asset], dependencies=[Depends(require_auditor)])
def get_assets(db: Session = Depends(get_session)):
    return db.exec(select(Asset)).all()

@router.post("/assets", response_model=Asset, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_engineer)])
def create_asset(asset: Asset, db: Session = Depends(get_session)):
    db.add(asset)
    db.commit()
    db.refresh(asset)
    # Generate initial zero-risk score
    initial_score = RiskScore(asset_id=asset.id, score=0.0, cvss_components={"max_cvss": 0.0})
    db.add(initial_score)
    db.commit()
    return asset

@router.post("/trigger", response_model=ScanResult, dependencies=[Depends(require_engineer)])
def trigger_scan(
    asset_id: int, 
    scanner_type: str,  # Nmap, ZAP, Semgrep
    db: Session = Depends(get_session)
):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target asset not found"
        )
        
    if scanner_type not in ["Nmap", "ZAP", "Semgrep"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported scanner type. Choose 'Nmap', 'ZAP', or 'Semgrep'"
        )

    # Initialize ScanResult record
    scan_result = ScanResult(
        scanner_type=scanner_type,
        status="Running",
        started_at=datetime.utcnow()
    )
    db.add(scan_result)
    db.commit()
    db.refresh(scan_result)

    # Send scan task to Celery queue asynchronously
    run_scan_task.delay(scan_result.id, asset.id)

    return scan_result

@router.get("/history", response_model=List[ScanResult], dependencies=[Depends(require_auditor)])
def get_scan_history(db: Session = Depends(get_session)):
    return db.exec(select(ScanResult).order_by(ScanResult.started_at.desc())).all()

@router.get("/vulnerabilities", response_model=List[Vulnerability], dependencies=[Depends(require_auditor)])
def get_vulnerabilities(db: Session = Depends(get_session)):
    return db.exec(select(Vulnerability).order_by(Vulnerability.status, Vulnerability.cvss_score.desc())).all()

@router.post("/vulnerabilities/{vuln_id}/status", response_model=Vulnerability, dependencies=[Depends(require_engineer)])
def update_vulnerability_status(
    vuln_id: int, 
    new_status: str,  # Mitigated, FalsePositive, RiskAccepted, Open
    db: Session = Depends(get_session)
):
    vuln = db.get(Vulnerability, vuln_id)
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
        
    if new_status not in ["Mitigated", "FalsePositive", "RiskAccepted", "Open"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid status parameter"
        )

    vuln.status = new_status
    if new_status == "Mitigated":
        vuln.remediated_at = datetime.utcnow()
    else:
        vuln.remediated_at = None
        
    db.add(vuln)
    db.commit()
    db.refresh(vuln)

    # Recalculate asset risk since vulnerability status has changed
    recalculate_asset_risk(db, vuln.asset_id)

    return vuln

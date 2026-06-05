from fastapi import APIRouter, Depends, HTTPException, status
from sqlmodel import Session, select
from typing import List, Dict, Any
from datetime import datetime

from app.db import get_session
from app.auth.dependencies import PermissionChecker
from app.audit_engine.models import IAMIdentity, AuditFinding, LogEntry
from app.audit_engine.services import ingest_iam_data, analyze_identities, ingest_siem_log

router = APIRouter(prefix="/api/audit", tags=["Access Audit & SIEM Engine"])

# Permissions required: read:audits, write:audits
require_auditor = PermissionChecker(required_permissions=["read:audits"])
require_security_engineer = PermissionChecker(required_permissions=["run:scans"])

@router.get("/identities", response_model=List[IAMIdentity], dependencies=[Depends(require_auditor)])
def get_identities(db: Session = Depends(get_session)):
    return db.exec(select(IAMIdentity)).all()

@router.post("/ingest", response_model=List[IAMIdentity], dependencies=[Depends(require_security_engineer)])
def ingest_identities(raw_data: List[Dict[str, Any]], db: Session = Depends(get_session)):
    try:
        return ingest_iam_data(db, raw_data)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to ingest identity data: {str(e)}"
        )

@router.post("/analyze", response_model=List[AuditFinding], dependencies=[Depends(require_security_engineer)])
def trigger_audit_analysis(db: Session = Depends(get_session)):
    return analyze_identities(db)

@router.get("/findings", response_model=List[AuditFinding], dependencies=[Depends(require_auditor)])
def get_findings(db: Session = Depends(get_session)):
    return db.exec(select(AuditFinding).order_by(AuditFinding.status.desc(), AuditFinding.created_at.desc())).all()

@router.post("/findings/{finding_id}/resolve", response_model=AuditFinding, dependencies=[Depends(require_security_engineer)])
def resolve_finding(finding_id: int, db: Session = Depends(get_session)):
    finding = db.get(AuditFinding, finding_id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Audit finding not found"
        )
    
    finding.status = "Resolved"
    finding.resolved_at = datetime.utcnow()
    db.add(finding)
    db.commit()
    db.refresh(finding)
    return finding

@router.post("/logs/ingest", response_model=LogEntry, dependencies=[Depends(require_security_engineer)])
def ingest_log_event(raw_log: Dict[str, Any], db: Session = Depends(get_session)):
    try:
        return ingest_siem_log(db, raw_log)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to ingest log entry: {str(e)}"
        )

@router.get("/logs", response_model=List[LogEntry], dependencies=[Depends(require_auditor)])
def get_logs(db: Session = Depends(get_session)):
    return db.exec(select(LogEntry).order_by(LogEntry.timestamp.desc()).limit(100)).all()

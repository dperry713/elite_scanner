from fastapi import APIRouter, Depends, HTTPException, status
from sqlmodel import Session, select
from typing import List, Dict, Any
import os
import json

from app.db import get_session
from app.auth.dependencies import PermissionChecker
from app.compliance_engine.models import ComplianceControl, Evidence
from app.compliance_engine.services import evaluate_control

router = APIRouter(prefix="/api/compliance", tags=["Compliance Engine & Evidence Collector"])

require_auditor = PermissionChecker(required_permissions=["read:compliance"])
require_engineer = PermissionChecker(required_permissions=["run:scans"])

@router.get("/controls", response_model=List[ComplianceControl], dependencies=[Depends(require_auditor)])
def get_controls(db: Session = Depends(get_session)):
    return db.exec(select(ComplianceControl).order_by(ComplianceControl.requirement_id)).all()

@router.post("/controls/{control_id}/evaluate", response_model=ComplianceControl, dependencies=[Depends(require_engineer)])
def trigger_control_evaluation(control_id: int, db: Session = Depends(get_session)):
    control = db.get(ComplianceControl, control_id)
    if not control:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Compliance control not found"
        )
    try:
        return evaluate_control(db, control_id)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Evaluation failed: {str(e)}"
        )

@router.get("/evidence", response_model=List[Evidence], dependencies=[Depends(require_auditor)])
def get_evidence_list(db: Session = Depends(get_session)):
    return db.exec(select(Evidence).order_by(Evidence.collected_at.desc())).all()

@router.get("/evidence/{evidence_id}/download", dependencies=[Depends(require_auditor)])
def download_evidence(evidence_id: int, db: Session = Depends(get_session)):
    evidence = db.get(Evidence, evidence_id)
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence record not found"
        )
    
    file_path = os.path.join("c:/Users/d/elite_scanner/evidence", evidence.file_name)
    if not os.path.exists(file_path):
        # Fallback: if file doesn't exist, we can mock it or return empty
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence file {evidence.file_name} not found on local storage"
        )
        
    with open(file_path, "r", encoding="utf-8") as f:
        try:
            content = json.load(f)
        except Exception:
            f.seek(0)
            content = {"raw_content": f.read()}
            
    return {
        "id": evidence.id,
        "control_id": evidence.control_id,
        "file_name": evidence.file_name,
        "file_hash": evidence.file_hash,
        "collected_at": evidence.collected_at,
        "collector_type": evidence.collector_type,
        "data": content
    }

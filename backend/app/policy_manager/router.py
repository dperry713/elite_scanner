from fastapi import APIRouter, Depends, HTTPException, status
from sqlmodel import Session, select
from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel

from app.db import get_session
from app.auth.dependencies import PermissionChecker
from app.policy_manager.models import Policy, PolicyVersion

router = APIRouter(prefix="/api/policies", tags=["Policy & Procedure Manager"])

require_auditor = PermissionChecker(required_permissions=["read:policies"])
require_engineer = PermissionChecker(required_permissions=["write:policies"])

class PolicyCreate(BaseModel):
    title: str
    category: str
    content: str

class VersionCreate(BaseModel):
    content: str

@router.get("", response_model=List[Policy], dependencies=[Depends(require_auditor)])
def list_policies(db: Session = Depends(get_session)):
    return db.exec(select(Policy)).all()

@router.get("/{slug}", dependencies=[Depends(require_auditor)])
def get_policy(slug: str, db: Session = Depends(get_session)):
    policy = db.exec(select(Policy).where(Policy.slug == slug)).first()
    if not policy:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found"
        )
    
    # Fetch all versions
    versions = db.exec(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == policy.id)
        .order_by(PolicyVersion.version.desc())
    ).all()
    
    # Get currently approved version, fallback to latest draft
    active_version = next((v for v in versions if v.status == "Approved"), None)
    if not active_version and versions:
        active_version = versions[0]
        
    return {
        "policy": policy,
        "active_version": active_version,
        "history": versions
    }

@router.post("", response_model=Policy, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_engineer)])
def create_new_policy(policy_in: PolicyCreate, db: Session = Depends(get_session)):
    slug = policy_in.title.lower().replace(" ", "-").replace("&", "and")
    
    existing = db.exec(select(Policy).where(Policy.slug == slug)).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Policy with matching title/slug already exists"
        )
        
    policy = Policy(
        title=policy_in.title,
        slug=slug,
        category=policy_in.category,
        current_version=1
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    
    version = PolicyVersion(
        policy_id=policy.id,
        version=1,
        content=policy_in.content,
        status="Draft"
    )
    db.add(version)
    db.commit()
    
    return policy

@router.post("/{policy_id}/version", response_model=PolicyVersion, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_engineer)])
def create_policy_version(policy_id: int, version_in: VersionCreate, db: Session = Depends(get_session)):
    policy = db.get(Policy, policy_id)
    if not policy:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found"
        )
        
    # Get highest version
    latest = db.exec(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == policy_id)
        .order_by(PolicyVersion.version.desc())
    ).first()
    
    next_num = (latest.version + 1) if latest else 1
    
    new_version = PolicyVersion(
        policy_id=policy_id,
        version=next_num,
        content=version_in.content,
        status="Draft"
    )
    db.add(new_version)
    db.commit()
    db.refresh(new_version)
    return new_version

@router.post("/version/{version_id}/approve", response_model=PolicyVersion, dependencies=[Depends(require_engineer)])
def approve_policy_version(
    version_id: int, 
    approved_by_email: str = "admin@elitescanner.local", # Mock approval context
    db: Session = Depends(get_session)
):
    version = db.get(PolicyVersion, version_id)
    if not version:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy version not found"
        )
        
    # Mark old approved versions as Archived
    old_approved = db.exec(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == version.policy_id, PolicyVersion.status == "Approved")
    ).all()
    for o in old_approved:
        o.status = "Archived"
        db.add(o)
        
    version.status = "Approved"
    version.approved_by = approved_by_email
    db.add(version)
    
    # Update policy counter
    policy = db.get(Policy, version.policy_id)
    if policy:
        policy.current_version = version.version
        db.add(policy)
        
    db.commit()
    db.refresh(version)
    return version

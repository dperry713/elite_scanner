from sqlmodel import Session, select
from typing import List
from app.risk_engine.models import Asset, RiskScore
from app.scan_orchestrator.models import Vulnerability

CRITICALITY_WEIGHTS = {
    "Critical": 1.5,
    "High": 1.2,
    "Medium": 1.0,
    "Low": 0.8
}

def recalculate_asset_risk(db: Session, asset_id: int) -> RiskScore:
    """
    Recalculates the risk score of an asset based on its open vulnerabilities
    and its asset criticality level.
    """
    asset = db.get(Asset, asset_id)
    if not asset:
        raise ValueError(f"Asset with id {asset_id} not found")

    # Fetch open vulnerabilities
    statement = select(Vulnerability).where(
        Vulnerability.asset_id == asset_id,
        Vulnerability.status == "Open"
    )
    open_vulns = db.exec(statement).all()

    if not open_vulns:
        score = 0.0
        cvss_components = {"max_cvss": 0.0, "count": 0}
    else:
        cvss_scores = [v.cvss_score for v in open_vulns]
        max_cvss = max(cvss_scores)
        count = len(cvss_scores)
        
        # Risk score = max CVSS * asset criticality weight
        weight = CRITICALITY_WEIGHTS.get(asset.criticality, 1.0)
        score = min(10.0, max_cvss * weight)
        score = round(score, 2)
        
        cvss_components = {
            "max_cvss": max_cvss,
            "count": count,
            "all_scores": cvss_scores
        }

    weight = CRITICALITY_WEIGHTS.get(asset.criticality, 1.0)
    new_risk = RiskScore(
        asset_id=asset_id,
        score=score,
        cvss_components=cvss_components,
        contextual_weight=weight
    )
    db.add(new_risk)
    db.commit()
    db.refresh(new_risk)
    return new_risk

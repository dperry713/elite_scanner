from datetime import datetime, timezone
from typing import List, Optional, Dict, TYPE_CHECKING
from sqlmodel import SQLModel, Field, Relationship, Column, JSON

if TYPE_CHECKING:
    from app.scan_orchestrator.models import Vulnerability

class Asset(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    type: str = Field(default="host")  # e.g., cloud_vm, container, saas_app, host
    criticality: str = Field(default="Medium")  # Low, Medium, High, Critical
    owner: str
    metadata_fields: Dict = Field(default={}, sa_column=Column(JSON))  # OS, IP, Cloud Provider, etc.
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    risk_scores: List["RiskScore"] = Relationship(back_populates="asset")
    vulnerabilities: List["Vulnerability"] = Relationship(back_populates="asset")

class RiskScore(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    asset_id: int = Field(foreign_key="asset.id")
    score: float = Field(default=0.0)  # 0.0 to 10.0
    cvss_components: Dict = Field(default={}, sa_column=Column(JSON))
    contextual_weight: float = Field(default=1.0)
    calculated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    asset: Asset = Relationship(back_populates="risk_scores")

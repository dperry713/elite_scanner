from datetime import datetime
from typing import Optional, Dict, List
from sqlmodel import SQLModel, Field, Relationship, Column, JSON
from app.risk_engine.models import Asset

class Vulnerability(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    cve_id: Optional[str] = Field(default=None, index=True)  # CVE or custom ID
    title: str
    description: str
    cvss_score: float = Field(default=0.0)
    severity: str = Field(default="Medium")  # Info, Low, Medium, High, Critical
    status: str = Field(default="Open")  # Open, Mitigated, FalsePositive, RiskAccepted
    first_seen: datetime = Field(default_factory=datetime.utcnow)
    remediated_at: Optional[datetime] = None

    asset_id: int = Field(foreign_key="asset.id")
    asset: Asset = Relationship(back_populates="vulnerabilities")

class ScanResult(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    scanner_type: str = Field(index=True)  # Nmap, ZAP, Semgrep
    status: str = Field(default="Running")  # Running, Completed, Failed
    started_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    raw_output: Dict = Field(default={}, sa_column=Column(JSON))
    vulnerabilities_found: int = Field(default=0)

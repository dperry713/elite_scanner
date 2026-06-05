from datetime import datetime
from typing import Optional, List
from sqlmodel import SQLModel, Field, Relationship

class ComplianceControl(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    framework: str = Field(index=True)  # PCI-DSS-v4, NIST-800-53, ISO-27001
    requirement_id: str = Field(index=True)  # e.g., "6.4.3", "8.3.1"
    title: str
    description: str
    status: str = Field(default="NonCompliant")  # Compliant, NonCompliant, NotApplicable
    last_evaluated: datetime = Field(default_factory=datetime.utcnow)

    evidence_items: List["Evidence"] = Relationship(back_populates="control")

class Evidence(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    control_id: int = Field(foreign_key="compliancecontrol.id")
    file_name: str
    file_hash: str  # SHA-256 signature
    file_url: str   # Reference path in package/evidence system
    collected_at: datetime = Field(default_factory=datetime.utcnow)
    collector_type: str  # IAM_Auditor, Vuln_Scanner, Patch_Manager, manual

    control: ComplianceControl = Relationship(back_populates="evidence_items")

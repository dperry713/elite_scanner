from datetime import datetime
from typing import Optional, Dict, List
from sqlmodel import SQLModel, Field, Relationship, Column, JSON

class IAMIdentity(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(index=True)
    provider: str = Field(index=True)  # AWS, Azure, GCP, LDAP, Okta
    roles_assigned: List[str] = Field(default=[], sa_column=Column(JSON))
    policies_attached: List[str] = Field(default=[], sa_column=Column(JSON))
    last_active: datetime = Field(default_factory=datetime.utcnow)
    is_dormant: bool = Field(default=False)

    findings: List["AuditFinding"] = Relationship(back_populates="identity")

class AuditFinding(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    identity_id: Optional[int] = Field(default=None, foreign_key="iamidentity.id")
    type: str = Field(index=True)  # ExcessivePrivilege, DormantAccount, ToxicCombination, LogAnomaly
    description: str
    severity: str = Field(default="Medium")  # Low, Medium, High, Critical
    status: str = Field(default="Open")  # Open, Resolved
    created_at: datetime = Field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None

    identity: Optional[IAMIdentity] = Relationship(back_populates="findings")

class LogEntry(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: datetime = Field(default_factory=datetime.utcnow, index=True)
    source_system: str = Field(index=True)  # AWS CloudTrail, Linux Syslog, Azure Activity
    event_name: str
    user_identity: Optional[str] = Field(default=None, index=True)
    ip_address: Optional[str] = None
    status: str = Field(default="Success")  # Success, Failure
    raw_payload: Dict = Field(default={}, sa_column=Column(JSON))
    is_anomaly: bool = Field(default=False, index=True)

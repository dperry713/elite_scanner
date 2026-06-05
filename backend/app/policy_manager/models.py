from datetime import datetime
from typing import Optional, List
from sqlmodel import SQLModel, Field, Relationship

class Policy(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    title: str = Field(index=True)
    slug: str = Field(unique=True, index=True)
    category: str = Field(index=True)  # Access Control, Encryption, Incident Response, etc.
    current_version: int = Field(default=1)

    versions: List["PolicyVersion"] = Relationship(back_populates="policy")

class PolicyVersion(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    policy_id: int = Field(foreign_key="policy.id")
    version: int = Field(default=1)
    content: str  # Markdown policy content
    status: str = Field(default="Draft")  # Draft, Approved, Archived
    approved_by: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)

    policy: Policy = Relationship(back_populates="versions")

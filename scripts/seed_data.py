import os
import sys
from datetime import datetime, timedelta

# Adjust python path to import app modules
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "backend"))

from sqlmodel import SQLModel, Session, create_engine, select
from app.config import settings
from app.auth.models import User, Role
from app.auth.security import get_password_hash
from app.risk_engine.models import Asset, RiskScore
from app.scan_orchestrator.models import Vulnerability, ScanResult
from app.audit_engine.models import IAMIdentity, AuditFinding, LogEntry
from app.compliance_engine.models import ComplianceControl, Evidence
from app.policy_manager.models import Policy, PolicyVersion

# Establish database engine
engine = create_engine(settings.DATABASE_URL)

def seed():
    # Force create all tables based on SQLModel metadata
    print("Initializing database tables...")
    SQLModel.metadata.create_all(engine)
    
    with Session(engine) as session:
        # Check if roles already exist
        if session.exec(select(Role)).first():
            print("Database already seeded. Skipping...")
            return
            
        print("Seeding Roles...")
        admin_role = Role(
            name="admin",
            description="Root system administrator",
            permissions=["*"]
        )
        auditor_role = Role(
            name="auditor",
            description="External or internal compliance auditor",
            permissions=["read:assets", "read:vulnerabilities", "read:audits", "read:compliance", "read:policies"]
        )
        engineer_role = Role(
            name="security_engineer",
            description="Security operations engineer",
            permissions=[
                "read:assets", "write:assets", 
                "read:vulnerabilities", "write:vulnerabilities", "run:scans", 
                "read:compliance", "write:policies"
            ]
        )
        session.add_all([admin_role, auditor_role, engineer_role])
        session.commit()
        session.refresh(admin_role)
        session.refresh(auditor_role)
        session.refresh(engineer_role)
        
        print("Seeding Users...")
        admin_user = User(
            email="admin@elitescanner.local",
            hashed_password=get_password_hash("AdminSecure2026!"),
            role_id=admin_role.id
        )
        auditor_user = User(
            email="auditor@elitescanner.local",
            hashed_password=get_password_hash("AuditorSecure2026!"),
            role_id=auditor_role.id
        )
        engineer_user = User(
            email="engineer@elitescanner.local",
            hashed_password=get_password_hash("EngineerSecure2026!"),
            role_id=engineer_role.id
        )
        session.add_all([admin_user, auditor_user, engineer_user])
        
        print("Seeding Assets...")
        asset_db = Asset(
            name="Production AWS Aurora DB",
            type="cloud_db",
            criticality="Critical",
            owner="DBA Team",
            metadata_fields={"OS": "AWS Aurora PostgreSQL 15.4", "IP": "10.0.1.4", "CloudProvider": "AWS", "Region": "us-east-1"}
        )
        asset_k8s = Asset(
            name="Azure K8s Control Plane Node",
            type="cloud_vm",
            criticality="High",
            owner="Platform Team",
            metadata_fields={"OS": "Ubuntu 22.04 LTS", "IP": "52.148.9.11", "CloudProvider": "Azure", "Region": "eastus"}
        )
        asset_web = Asset(
            name="Public Web Portal Server",
            type="host",
            criticality="Medium",
            owner="Security Ops",
            metadata_fields={"OS": "Alpine Linux/Nginx", "IP": "198.51.100.42", "CloudProvider": "AWS", "Region": "us-west-2"}
        )
        session.add_all([asset_db, asset_k8s, asset_web])
        session.commit()
        session.refresh(asset_db)
        session.refresh(asset_k8s)
        session.refresh(asset_web)

        # Seed initial risk scores
        score_db = RiskScore(asset_id=asset_db.id, score=2.5, cvss_components={"base": 2.5}, contextual_weight=1.0)
        score_k8s = RiskScore(asset_id=asset_k8s.id, score=7.8, cvss_components={"base": 7.5}, contextual_weight=1.2)
        score_web = RiskScore(asset_id=asset_web.id, score=5.4, cvss_components={"base": 5.0}, contextual_weight=1.1)
        session.add_all([score_db, score_k8s, score_web])

        print("Seeding Vulnerabilities...")
        vuln1 = Vulnerability(
            cve_id="CVE-2021-44228",
            title="Apache Log4j RCE (Log4Shell)",
            description="Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.",
            cvss_score=10.0,
            severity="Critical",
            status="Open",
            first_seen=datetime.utcnow() - timedelta(days=12),
            asset_id=asset_k8s.id
        )
        vuln2 = Vulnerability(
            cve_id="CVE-2023-38646",
            title="Metabase Remote Code Execution",
            description="Metabase before 0.46.6.1 allows remote attackers to execute arbitrary commands on the server host via a crafted setup-token.",
            cvss_score=9.8,
            severity="Critical",
            status="Open",
            first_seen=datetime.utcnow() - timedelta(days=4),
            asset_id=asset_web.id
        )
        vuln3 = Vulnerability(
            cve_id="CVE-2024-21626",
            title="runc Container Breakout (runc-exec-leak)",
            description="runc through 1.1.11 allows attackers to escape containers via file descriptor leakage inside execution environments.",
            cvss_score=8.6,
            severity="High",
            status="Mitigated",
            first_seen=datetime.utcnow() - timedelta(days=20),
            remediated_at=datetime.utcnow() - timedelta(days=2),
            asset_id=asset_k8s.id
        )
        session.add_all([vuln1, vuln2, vuln3])

        print("Seeding Compliance Controls (PCI DSS v4)...")
        control1 = ComplianceControl(
            framework="PCI-DSS-v4",
            requirement_id="1.2.1",
            title="Restrict inbound and outbound traffic",
            description="Restrict inbound and outbound traffic to that which is necessary for the cardholder data environment (CDE).",
            status="NonCompliant"
        )
        control2 = ComplianceControl(
            framework="PCI-DSS-v4",
            requirement_id="6.4.3",
            title="Manage production scripts on consumer browser",
            description="All user-facing web page scripts are authorized, integrity-validated, and updated routinely to prevent unauthorized script injections.",
            status="NonCompliant"
        )
        control3 = ComplianceControl(
            framework="PCI-DSS-v4",
            requirement_id="8.3.1",
            title="Strong passwords & MFA",
            description="Enforce strong passwords (minimum length, complexity) and require multi-factor authentication (MFA) for administrative access.",
            status="Compliant"
        )
        control4 = ComplianceControl(
            framework="PCI-DSS-v4",
            requirement_id="10.2.1",
            title="Enable audit logs",
            description="Implement audit trails to detect and track all administrative user actions and access to systems containing cardholder data.",
            status="Compliant"
        )
        session.add_all([control1, control2, control3, control4])
        session.commit()
        session.refresh(control3)
        session.refresh(control4)

        # Seed some evidence for the compliant controls
        evidence1 = Evidence(
            control_id=control3.id,
            file_name="mfa_config_aws_iam.json",
            file_hash="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            file_url="/evidence/mfa_config_aws_iam.json",
            collector_type="IAM_Auditor"
        )
        evidence2 = Evidence(
            control_id=control4.id,
            file_name="cloudtrail_logging_verification.txt",
            file_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            file_url="/evidence/cloudtrail_logging_verification.txt",
            collector_type="manual"
        )
        session.add_all([evidence1, evidence2])

        print("Seeding Policies...")
        policy1 = Policy(
            title="Access Control & Least Privilege Policy",
            slug="access-control-policy",
            category="Access Control"
        )
        policy2 = Policy(
            title="Vulnerability & Patch Management Policy",
            slug="patch-management-policy",
            category="Vulnerability Management"
        )
        session.add_all([policy1, policy2])
        session.commit()
        session.refresh(policy1)
        session.refresh(policy2)

        p1_version = PolicyVersion(
            policy_id=policy1.id,
            version=1,
            content="""# Access Control & Least Privilege Policy

## 1. Purpose
This policy defines the rules for granting, reviewing, and terminating access rights to all IT systems and SaaS applications.

## 2. Policy Requirements
* **Least Privilege**: Users must only be granted access rights necessary to perform their official duties.
* **MFA Enforcement**: Multi-factor authentication must be enabled for all administrative interfaces and remote access.
* **Dormant Accounts**: Accounts inactive for more than 90 days must be disabled immediately.
* **Privilege Reviews**: IAM permissions must be audited on a monthly basis.

## 3. Enforcement
Violations of this policy may lead to disciplinary action, up to and including termination of employment.
""",
            status="Approved",
            approved_by="admin@elitescanner.local"
        )
        p2_version = PolicyVersion(
            policy_id=policy2.id,
            version=1,
            content="""# Vulnerability & Patch Management Policy

## 1. Purpose
To ensure that all server hosts, databases, and application code are patched against known CVEs in a timely manner.

## 2. Severity-based SLA
* **Critical Vulnerabilities (CVSS >= 9.0)**: Must be patched within 72 hours of discovery.
* **High Vulnerabilities (7.0 <= CVSS < 9.0)**: Must be patched within 14 days of discovery.
* **Medium Vulnerabilities (4.0 <= CVSS < 7.0)**: Must be patched within 30 days of discovery.
* **Low Vulnerabilities (CVSS < 4.0)**: Evaluated for patching during scheduled release cycles.

## 3. Automated Scanning
Weekly vulnerability scans must be executed against all external-facing websites and weekly SAST checks must run on code commits.
""",
            status="Approved",
            approved_by="admin@elitescanner.local"
        )
        session.add_all([p1_version, p2_version])

        print("Seeding IAM Identities...")
        iam1 = IAMIdentity(
            username="excessive_developer_aws",
            provider="AWS",
            roles_assigned=["Developer", "AdministratorAccess"],  # Toxic combo/excessive
            policies_attached=["BillingFullAccess"],
            last_active=datetime.utcnow() - timedelta(hours=2),
            is_dormant=False
        )
        iam2 = IAMIdentity(
            username="retired_admin_ldap",
            provider="LDAP",
            roles_assigned=["SysAdmins"],
            policies_attached=[],
            last_active=datetime.utcnow() - timedelta(days=120),  # Dormant
            is_dormant=True
        )
        session.add_all([iam1, iam2])
        session.commit()
        session.refresh(iam1)
        session.refresh(iam2)

        # Seed findings for them
        finding1 = AuditFinding(
            identity_id=iam1.id,
            type="ExcessivePrivilege",
            description="User has AWS 'AdministratorAccess' combined with 'Developer' role. Violates least privilege principle.",
            severity="High",
            status="Open"
        )
        finding2 = AuditFinding(
            identity_id=iam2.id,
            type="DormantAccount",
            description="LDAP Account has been inactive for 120 days (exceeds the 90 days limit) and remains active.",
            severity="Medium",
            status="Open"
        )
        session.add_all([finding1, finding2])

        print("Seeding Log Entries (SIEM Ingestion)...")
        log1 = LogEntry(
            source_system="AWS CloudTrail",
            event_name="AuthorizeSecurityGroupIngress",
            user_identity="excessive_developer_aws",
            ip_address="198.51.100.10",
            status="Success",
            raw_payload={"security_group": "sg-0123abc456", "port_range": "0-65535", "cidr": "0.0.0.0/0"},
            is_anomaly=True
        )
        log2 = LogEntry(
            source_system="Linux Syslog",
            event_name="SSH Login Attempt",
            user_identity="root",
            ip_address="185.190.140.23",
            status="Failure",
            raw_payload={"message": "Failed password for root from 185.190.140.23 port 43210 ssh2"},
            is_anomaly=False
        )
        session.add_all([log1, log2])

        session.commit()
        print("Database seeding completed successfully!")

if __name__ == "__main__":
    seed()

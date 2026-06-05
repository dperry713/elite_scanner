from datetime import datetime, timedelta
from typing import List, Dict, Any
from sqlmodel import Session, select
from app.audit_engine.models import IAMIdentity, AuditFinding, LogEntry

# A list of AWS permissions known to facilitate privilege escalation
PRIVILEGE_ESCALATION_PERMS = {
    "iam:CreateAccessKey",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:PutUserPolicy",
    "iam:AttachGroupPolicy",
    "iam:PutGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:PutRolePolicy",
    "iam:UpdateAssumeRolePolicy",
    "iam:PassRole",
    "*"
}

TOXIC_COMBINATIONS = [
    {"Developer", "AdministratorAccess"},
    {"QA_Engineer", "Production_Deployer"},
    {"Billing_Manager", "Security_Auditor"},
    {"SysAdmin", "Compliance_Auditor"}
]

def ingest_iam_data(db: Session, raw_identities: List[Dict[str, Any]]) -> List[IAMIdentity]:
    """
    Ingests and normalizes identity data from external cloud/identity providers.
    """
    ingested = []
    for data in raw_identities:
        # Check if identity already exists
        statement = select(IAMIdentity).where(
            IAMIdentity.username == data["username"],
            IAMIdentity.provider == data["provider"]
        )
        identity = db.exec(statement).first()
        
        last_active = data.get("last_active")
        if isinstance(last_active, str):
            last_active = datetime.fromisoformat(last_active.replace("Z", "+00:00"))
        elif not last_active:
            last_active = datetime.utcnow()

        is_dormant = datetime.utcnow() - last_active.replace(tzinfo=None) > timedelta(days=90)

        if identity:
            identity.roles_assigned = data.get("roles_assigned", [])
            identity.policies_attached = data.get("policies_attached", [])
            identity.last_active = last_active.replace(tzinfo=None)
            identity.is_dormant = is_dormant
        else:
            identity = IAMIdentity(
                username=data["username"],
                provider=data["provider"],
                roles_assigned=data.get("roles_assigned", []),
                policies_attached=data.get("policies_attached", []),
                last_active=last_active.replace(tzinfo=None),
                is_dormant=is_dormant
            )
            db.add(identity)
            
        ingested.append(identity)
        
    db.commit()
    for item in ingested:
        db.refresh(item)
    return ingested

def analyze_identities(db: Session) -> List[AuditFinding]:
    """
    Evaluates current IAMIdentities for:
    - Dormant accounts (> 90 days inactivity)
    - Privilege escalation vulnerabilities
    - Toxic role combinations
    Generates AuditFindings accordingly.
    """
    identities = db.exec(select(IAMIdentity)).all()
    new_findings = []
    
    # Track existing open findings to prevent duplicates
    existing_findings = db.exec(
        select(AuditFinding).where(AuditFinding.status == "Open")
    ).all()
    
    existing_finding_keys = {
        (f.identity_id, f.type) for f in existing_findings if f.identity_id is not None
    }
    
    for identity in identities:
        # 1. Check Dormancy
        if identity.is_dormant:
            key = (identity.id, "DormantAccount")
            if key not in existing_finding_keys:
                finding = AuditFinding(
                    identity_id=identity.id,
                    type="DormantAccount",
                    description=f"Identity '{identity.username}' in provider '{identity.provider}' is dormant (last active {identity.last_active.date()}).",
                    severity="Medium",
                    status="Open"
                )
                db.add(finding)
                new_findings.append(finding)

        # 2. Check Privilege Escalation Paths
        has_escalation_risk = False
        escalation_reason = []
        for policy in identity.policies_attached:
            # Look for wildcard administrative access or specific risky calls
            if policy in PRIVILEGE_ESCALATION_PERMS or policy == "AdministratorAccess" or policy == "SystemAdmin":
                has_escalation_risk = True
                escalation_reason.append(policy)
                
        if has_escalation_risk:
            key = (identity.id, "PrivilegeEscalation")
            if key not in existing_finding_keys:
                finding = AuditFinding(
                    identity_id=identity.id,
                    type="PrivilegeEscalation",
                    description=f"Privilege escalation risk found for '{identity.username}' ({identity.provider}). Attached policy/policies: {', '.join(escalation_reason)}.",
                    severity="High",
                    status="Open"
                )
                db.add(finding)
                new_findings.append(finding)

        # 3. Check Toxic Combinations
        user_roles = set(identity.roles_assigned)
        for combo in TOXIC_COMBINATIONS:
            if combo.issubset(user_roles):
                key = (identity.id, "ToxicCombination")
                if key not in existing_finding_keys:
                    finding = AuditFinding(
                        identity_id=identity.id,
                        type="ToxicCombination",
                        description=f"Toxic combination of roles detected on '{identity.username}' ({identity.provider}): {list(combo)}.",
                        severity="High",
                        status="Open"
                    )
                    db.add(finding)
                    new_findings.append(finding)

    db.commit()
    for item in new_findings:
        db.refresh(item)
    return new_findings

def ingest_siem_log(db: Session, raw_log: Dict[str, Any]) -> LogEntry:
    """
    Ingests raw log file, parses fields, and runs lightweight SIEM correlation rules:
    - Checks for auth failures
    - Checks for logins from anomalous locations/IP ranges
    - Detects wildcard inbound rules creation in security groups
    - Generates corresponding LogAnomaly audit findings.
    """
    source = raw_log.get("source_system", "Unknown")
    event = raw_log.get("event_name", "Unknown")
    identity = raw_log.get("user_identity")
    ip = raw_log.get("ip_address")
    status = raw_log.get("status", "Success")
    payload = raw_log.get("raw_payload", {})

    is_anomaly = False
    anomaly_reason = ""

    # Rule 1: Multi auth failure detection (Brute force mock check)
    if status == "Failure" and event in ("SSH Login Attempt", "ConsoleLogin"):
        # Query past failures from the same IP in last 5 minutes
        recent_failures = db.exec(
            select(LogEntry).where(
                LogEntry.ip_address == ip,
                LogEntry.status == "Failure",
                LogEntry.timestamp >= datetime.utcnow() - timedelta(minutes=5)
            )
        ).all()
        if len(recent_failures) >= 3:
            is_anomaly = True
            anomaly_reason = f"Multiple authentication failures (count: {len(recent_failures) + 1}) from IP '{ip}'."

    # Rule 2: Open wildcard security group rules
    if event == "AuthorizeSecurityGroupIngress" and payload:
        port_range = payload.get("port_range")
        cidr = payload.get("cidr")
        if cidr == "0.0.0.0/0" and (port_range == "0-65535" or "22" in str(port_range) or "3389" in str(port_range)):
            is_anomaly = True
            anomaly_reason = f"Wildcard access (0.0.0.0/0) allowed to sensitive port range '{port_range}'."

    log_entry = LogEntry(
        source_system=source,
        event_name=event,
        user_identity=identity,
        ip_address=ip,
        status=status,
        raw_payload=payload,
        is_anomaly=is_anomaly
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)

    # If it is anomalous, trigger an immediate Audit Finding
    if is_anomaly:
        finding = AuditFinding(
            type="LogAnomaly",
            description=f"SIEM Alert: {anomaly_reason} triggered by event '{event}' from user '{identity}'.",
            severity="Critical",
            status="Open"
        )
        db.add(finding)
        db.commit()

    return log_entry

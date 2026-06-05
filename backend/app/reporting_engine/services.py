from io import BytesIO
from datetime import datetime
from sqlmodel import Session, select
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from app.compliance_engine.models import ComplianceControl
from app.scan_orchestrator.models import Vulnerability
from app.audit_engine.models import AuditFinding, IAMIdentity
from app.risk_engine.models import Asset, RiskScore

def generate_pdf_report(db: Session) -> BytesIO:
    """
    Generates a professional executive-ready PDF report of the organization's
    compliance level, vulnerability footprint, and IAM audit results.
    """
    # 1. Fetch statistics
    controls = db.exec(select(ComplianceControl)).all()
    vulns = db.exec(select(Vulnerability).where(Vulnerability.status == "Open")).all()
    findings = db.exec(select(AuditFinding).where(AuditFinding.status == "Open")).all()
    assets = db.exec(select(Asset)).all()

    total_controls = len(controls)
    compliant_controls = sum(1 for c in controls if c.status == "Compliant")
    compliance_percent = round((compliant_controls / total_controls * 100), 1) if total_controls > 0 else 0.0

    vulns_by_sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for v in vulns:
        vulns_by_sev[v.severity] = vulns_by_sev.get(v.severity, 0) + 1

    # 2. Setup PDF template
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, 
        pagesize=letter,
        rightMargin=40, 
        leftMargin=40, 
        topMargin=40, 
        bottomMargin=40
    )
    
    styles = getSampleStyleSheet()
    
    # Custom elegant styles
    title_style = ParagraphStyle(
        "CoverTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=26,
        leading=32,
        textColor=colors.HexColor("#1e293b"),
        alignment=0, # Left-aligned
        spaceAfter=15
    )
    
    subtitle_style = ParagraphStyle(
        "CoverSubtitle",
        parent=styles["Normal"],
        fontSize=13,
        leading=16,
        textColor=colors.HexColor("#475569"),
        spaceAfter=30
    )

    section_heading = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=18,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=20,
        spaceAfter=10,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        "BodyTextCustom",
        parent=styles["BodyText"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#334155")
    )
    
    warning_style = ParagraphStyle(
        "WarningText",
        parent=body_style,
        textColor=colors.HexColor("#b91c1c")
    )

    story = []

    # Title & Metadata
    story.append(Paragraph("ELITE SCANNER - EXECUTIVE AUDIT REPORT", title_style))
    story.append(Paragraph(f"Generated on: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", subtitle_style))
    story.append(Spacer(1, 15))

    # EXECUTIVE SUMMARY SECTION
    story.append(Paragraph("1. Executive Summary", section_heading))
    summary_text = (
        f"This security and compliance audit report provides a comprehensive summary of the system access controls, "
        f"vulnerability metrics, and compliance framework configurations. Currently, the system monitors "
        f"<b>{len(assets)}</b> active production assets. The overall evaluated PCI DSS v4 compliance status is "
        f"currently at <b>{compliance_percent}%</b>. Below is the summary of security violations and findings."
    )
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 15))

    # Stats Table
    stats_data = [
        ["Compliance Metric", "Value", "Status Indicator"],
        ["PCI DSS v4 Alignment", f"{compliance_percent}%", "Action Required" if compliance_percent < 100 else "Compliant"],
        ["Open Vulnerabilities", str(len(vulns)), "Needs Patching" if len(vulns) > 0 else "Secure"],
        ["IAM Audit Violations", str(len(findings)), "Attention Required" if len(findings) > 0 else "Compliant"]
    ]
    
    stats_table = Table(stats_data, colWidths=[200, 150, 150])
    stats_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#0f172a")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,0), 6),
        ('TOPPADDING', (0,0), (-1,0), 6),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('FONTNAME', (0,1), (-1,-1), 'Helvetica'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#f8fafc")]),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 20))

    # COMPLIANCE MATRICES
    story.append(Paragraph("2. PCI DSS v4 Compliance Checklist", section_heading))
    compliance_data = [["Requirement ID", "Requirement Title", "Current Status"]]
    for ctrl in controls:
        compliance_data.append([
            ctrl.requirement_id, 
            ctrl.title, 
            ctrl.status
        ])
    
    comp_table = Table(compliance_data, colWidths=[100, 300, 100])
    comp_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#475569")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,0), 6),
        ('TOPPADDING', (0,0), (-1,0), 6),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('FONTNAME', (0,1), (-1,-1), 'Helvetica'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(comp_table)
    story.append(Spacer(1, 20))

    # VULNERABILITY FOOTPRINT
    story.append(Paragraph("3. Vulnerability Footprint (Open CVEs)", section_heading))
    story.append(Paragraph(
        f"Critical: {vulns_by_sev['Critical']} | High: {vulns_by_sev['High']} | Medium: {vulns_by_sev['Medium']} | Low: {vulns_by_sev['Low']}", 
        body_style
    ))
    story.append(Spacer(1, 8))

    vuln_data = [["CVE ID", "Title", "Severity", "Asset", "Status"]]
    for v in vulns:
        vuln_data.append([
            v.cve_id or "Custom",
            v.title[:35] + "..." if len(v.title) > 35 else v.title,
            v.severity,
            v.asset.name[:20] if v.asset else "Unknown",
            v.status
        ])
        
    if len(vulns) == 0:
        vuln_data.append(["No open vulnerabilities found", "", "", "", ""])

    vuln_table = Table(vuln_data, colWidths=[80, 200, 60, 100, 60])
    vuln_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#334155")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,0), 6),
        ('TOPPADDING', (0,0), (-1,0), 6),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('FONTNAME', (0,1), (-1,-1), 'Helvetica'),
        ('FONTSIZE', (0,0), (-1,-1), 8),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(vuln_table)
    story.append(Spacer(1, 20))

    # ACCESS AUDIT & IDENTITY THREATS
    story.append(Paragraph("4. User Access Audit Findings", section_heading))
    findings_data = [["Type", "Details", "Severity", "Status"]]
    for f in findings:
        findings_data.append([
            f.type,
            f.description[:60] + "..." if len(f.description) > 60 else f.description,
            f.severity,
            f.status
        ])
    if len(findings) == 0:
        findings_data.append(["No active access compliance findings", "", "", ""])

    findings_table = Table(findings_data, colWidths=[120, 240, 70, 70])
    findings_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#64748b")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,0), 6),
        ('TOPPADDING', (0,0), (-1,0), 6),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('FONTNAME', (0,1), (-1,-1), 'Helvetica'),
        ('FONTSIZE', (0,0), (-1,-1), 8),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(findings_table)
    
    # Render PDF document
    doc.build(story)
    buffer.seek(0)
    return buffer

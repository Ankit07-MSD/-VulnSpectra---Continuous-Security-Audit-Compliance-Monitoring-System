from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


class ReportService:
    def __init__(self, reports_dir):
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def build_report(self, scan_id, target, vulnerabilities, compliance_result, risk_result):
        report_path = self.reports_dir / f"vulnspectra_report_{scan_id}.pdf"
        styles = getSampleStyleSheet()
        doc = SimpleDocTemplate(str(report_path), pagesize=A4)

        elements = [
            Paragraph("VulnSpectra Security Audit Report", styles["Title"]),
            Spacer(1, 12),
            Paragraph(f"Target: {target}", styles["Normal"]),
            Paragraph(f"Risk Score: {risk_result['score']} ({risk_result['level']})", styles["Normal"]),
            Paragraph(f"Compliance: {compliance_result['percentage']}%", styles["Normal"]),
            Spacer(1, 12),
            Paragraph("Vulnerability Summary", styles["Heading2"]),
            self._table(
                [["Source", "Title", "Severity"]]
                + [[item["source"], item["title"], item["severity"]] for item in vulnerabilities.get("items", [])]
            ),
            Spacer(1, 12),
            Paragraph("Compliance Status", styles["Heading2"]),
            self._table(
                [["Framework", "Rule", "Status"]]
                + [[item["framework"], item["rule_name"], item["status"]] for item in compliance_result.get("checks", [])]
            ),
            Spacer(1, 12),
            Paragraph("Recommendations", styles["Heading2"]),
        ]

        for item in vulnerabilities.get("items", [])[:8]:
            elements.append(Paragraph(f"- {item['title']}: {item['details']}", styles["Normal"]))

        doc.build(elements)
        return report_path

    @staticmethod
    def _table(data):
        table = Table(data, repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324d")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.lightgrey]),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        return table

import json
from datetime import UTC, datetime, timedelta, timezone

from app.models.database import get_connection


class StorageService:
    IST = timezone(timedelta(hours=5, minutes=30), name="IST")

    def __init__(self, database_path):
        self.database_path = database_path

    def save_scan(self, target, nmap_result, lynis_result, vulnerabilities, compliance_result, risk_result):
        now = datetime.now(UTC).astimezone(self.IST).isoformat(timespec="seconds")
        summary = f"{nmap_result['summary']} {lynis_result['summary']}"

        with get_connection(self.database_path) as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (target, scan_type, system_score, created_at, summary, network_snapshot, audit_snapshot)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target,
                    "full",
                    lynis_result.get("security_score", 0),
                    now,
                    summary,
                    json.dumps(nmap_result),
                    json.dumps(lynis_result),
                ),
            )
            scan_id = cursor.lastrowid

            for item in vulnerabilities.get("items", []):
                conn.execute(
                    """
                    INSERT INTO vulnerabilities (scan_id, source, title, details, severity)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (scan_id, item["source"], item["title"], item["details"], item["severity"]),
                )

            for check in compliance_result.get("checks", []):
                conn.execute(
                    """
                    INSERT INTO compliance (scan_id, framework, rule_name, status, details)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (scan_id, check["framework"], check["rule_name"], check["status"], check["details"]),
                )

            conn.execute(
                """
                INSERT INTO risk_scores (scan_id, score, risk_level, factors, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (scan_id, risk_result["score"], risk_result["level"], str(risk_result["factors"]), now),
            )
            conn.commit()

        return scan_id

    def latest_dashboard_data(self):
        with get_connection(self.database_path) as conn:
            latest_scan = conn.execute(
                """
                SELECT s.*, r.score, r.risk_level
                FROM scans s
                LEFT JOIN risk_scores r ON r.scan_id = s.id
                ORDER BY s.id DESC
                LIMIT 1
                """
            ).fetchone()

            if latest_scan is None:
                return None

            vulnerabilities = conn.execute(
                """
                SELECT source, title, details, severity
                FROM vulnerabilities
                WHERE scan_id = ?
                ORDER BY id DESC
                """,
                (latest_scan["id"],),
            ).fetchall()

            compliance = conn.execute(
                """
                SELECT framework, rule_name, status, details
                FROM compliance
                WHERE scan_id = ?
                ORDER BY id DESC
                """,
                (latest_scan["id"],),
            ).fetchall()

            history = conn.execute(
                """
                SELECT s.id, s.target, s.created_at, r.score, r.risk_level
                FROM scans s
                LEFT JOIN risk_scores r ON r.scan_id = s.id
                ORDER BY s.id DESC
                LIMIT 10
                """
            ).fetchall()

        return {
            "scan": dict(latest_scan),
            "vulnerabilities": [dict(row) for row in vulnerabilities],
            "compliance": [dict(row) for row in compliance],
            "history": [dict(row) for row in history],
            "ports": self._extract_ports(latest_scan["network_snapshot"]),
        }

    @staticmethod
    def _extract_ports(network_snapshot):
        if not network_snapshot:
            return []
        try:
            parsed = json.loads(network_snapshot)
        except json.JSONDecodeError:
            return []

        rows = []
        for device in parsed.get("devices", []):
            for port in device.get("ports", []):
                rows.append(
                    {
                        "ip": device.get("ip", ""),
                        "port": port.get("port", ""),
                        "service": port.get("service", "unknown"),
                        "status": port.get("status", "unknown"),
                    }
                )
        return rows
